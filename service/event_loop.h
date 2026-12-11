// ancsbridged engine thread: one thread, a FIFO task queue and one-shot timers.
// Implements bt::Post (via poster()), bt::IClock and bt::ITimers.
//
// * post() is safe from any thread; tasks run in FIFO order on the loop thread. Tasks posted
//   before start() are kept and run once the thread starts.
// * after(ms, fn) runs fn once on the loop thread no earlier than ms milliseconds later; timers
//   with the same due time fire in creation order. cancel(id) is safe from any thread and a
//   cancelled timer never runs. Timer ids are never 0 and are unique among live timers.
// * stop() drains: every task already queued (and anything those tasks post while draining)
//   still runs; pending timers are discarded; then the thread exits. post() afterwards fails.
// * An exception escaping a task or timer is reported to the fatal handler with its HRESULT
//   (the host logs it, closes the store and exits with code 1).
// * Functions are always destroyed outside the internal lock, so a destructor may post.
#pragma once
#include "contracts/runtime_api.h"
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <deque>
#include <map>
#include <memory>
#include <mutex>
#include <new>
#include <set>
#include <thread>
#include <tuple>

namespace bt::svc {

// HRESULT of the exception currently being handled. Call only inside a catch block.
inline int32_t current_exception_hresult() noexcept {
    try {
        throw;
    } catch (winrt::hresult_error const& e) {
        return static_cast<int32_t>(e.code());
    } catch (std::bad_alloc const&) {
        return static_cast<int32_t>(E_OUTOFMEMORY);
    } catch (...) {
        return static_cast<int32_t>(E_UNEXPECTED);
    }
}

class EventLoop final : public IClock, public ITimers {
public:
    using Task = std::function<void()>;
    using FatalHandler = std::function<void(int32_t hr)>;

    EventLoop() : core_(std::make_shared<Core>()) {}
    explicit EventLoop(FatalHandler onFatal) : core_(std::make_shared<Core>()) { core_->fatal = std::move(onFatal); }
    EventLoop(EventLoop const&) = delete;
    EventLoop& operator=(EventLoop const&) = delete;
    ~EventLoop() override {
        if (is_loop_thread()) {  // destroyed from one of its own tasks: cannot join itself
            stop(0);
            if (thread_.joinable()) thread_.detach();
            return;
        }
        stop(INFINITE);
    }

    // Sets the fatal handler. Call before start().
    void set_fatal_handler(FatalHandler onFatal) { core_->fatal = std::move(onFatal); }

    bool start() {
        {
            std::lock_guard<std::mutex> lk(core_->mu);
            if (core_->state != State::idle) return false;
            core_->state = State::running;
        }
        auto core = core_;
        thread_ = std::thread([core] { core->run(); });
        return true;
    }

    bool post(Task fn) { return core_->post(std::move(fn)); }

    // A bt::Post bound to this loop. Safe to call even after the EventLoop object is gone
    // (the task is then dropped).
    Post poster() const {
        std::shared_ptr<Core> core = core_;
        return [core](std::function<void()> fn) { core->post(std::move(fn)); };
    }

    // Runs fn on the loop thread and waits up to timeoutMs for it to finish. Runs fn directly
    // when called on the loop thread. Returns false if fn did not finish in time or could not be
    // posted; fn then does not start later, but if it already started it may still be running
    // and the caller must treat the state as unknown (the host exits).
    bool run_sync(Task fn, uint32_t timeoutMs) {
        if (is_loop_thread()) {
            fn();
            return true;
        }
        auto sig = std::make_shared<SyncSignal>();
        bool posted = post([sig, fn = std::move(fn)]() mutable {
            {
                std::lock_guard<std::mutex> lk(sig->mu);
                if (sig->abandoned) return;
                sig->started = true;
            }
            struct Done {
                std::shared_ptr<SyncSignal> s;
                ~Done() {
                    std::lock_guard<std::mutex> lk(s->mu);
                    s->done = true;
                    s->cv.notify_all();
                }
            } done{sig};
            fn();
        });
        if (!posted) return false;
        std::unique_lock<std::mutex> lk(sig->mu);
        auto pred = [&] { return sig->done; };
        bool ok = timeoutMs == INFINITE ? (sig->cv.wait(lk, pred), true)
                                         : sig->cv.wait_for(lk, std::chrono::milliseconds(timeoutMs), pred);
        if (!ok) sig->abandoned = true;
        return ok;
    }

    // Drains queued tasks, discards timers, ends the thread. Returns true when the thread has
    // finished within timeoutMs (then it is joined). Idempotent. On the loop thread it only
    // requests the stop and returns false.
    bool stop(uint32_t timeoutMs = INFINITE) {
        std::deque<Task> dropped;
        bool hadThread = false;
        {
            std::lock_guard<std::mutex> lk(core_->mu);
            if (core_->state == State::idle) {
                core_->state = State::stopped;
                dropped.swap(core_->tasks);
            } else if (core_->state == State::running) {
                core_->state = State::stopping;
            }
            hadThread = thread_.joinable();
            core_->cv.notify_all();
        }
        dropped.clear();
        if (!hadThread) return true;
        if (is_loop_thread()) return false;
        if (WaitForSingleObject(core_->finished.get(), timeoutMs) != WAIT_OBJECT_0) return false;
        thread_.join();
        return true;
    }

    bool is_loop_thread() const { return core_->threadId.load() == GetCurrentThreadId(); }
    bool stopped() const {
        std::lock_guard<std::mutex> lk(core_->mu);
        return core_->state == State::stopped;
    }
    size_t pending_timers() const {
        std::lock_guard<std::mutex> lk(core_->mu);
        return core_->timers.size();
    }

    // ---- IClock
    uint64_t now_ticks() override {
        FILETIME ft{};
        GetSystemTimePreciseAsFileTime(&ft);
        return (static_cast<uint64_t>(ft.dwHighDateTime) << 32) | ft.dwLowDateTime;
    }

    // ---- ITimers
    uint32_t after(uint32_t ms, std::function<void()> fn) override { return core_->after(ms, std::move(fn)); }
    void cancel(uint32_t id) override { core_->cancel(id); }

private:
    using Clock = std::chrono::steady_clock;
    enum class State { idle, running, stopping, stopped };

    struct SyncSignal {
        std::mutex mu;
        std::condition_variable cv;
        bool started = false, done = false, abandoned = false;
    };

    struct Core {
        struct Timer {
            Clock::time_point due;
            uint64_t seq = 0;
            Task fn;
        };
        mutable std::mutex mu;
        std::condition_variable cv;
        std::deque<Task> tasks;
        std::map<uint32_t, Timer> timers;
        std::set<std::tuple<Clock::time_point, uint64_t, uint32_t>> order;
        uint32_t nextId = 1;
        uint64_t nextSeq = 1;
        State state = State::idle;
        std::atomic<DWORD> threadId{0};
        FatalHandler fatal;
        struct EventCloser {
            HANDLE h;
            ~EventCloser() {
                if (h) CloseHandle(h);
            }
            HANDLE get() const { return h; }
        } finished{CreateEventW(nullptr, TRUE, FALSE, nullptr)};

        bool post(Task fn) {
            if (!fn) return false;
            std::unique_lock<std::mutex> lk(mu);
            if (state == State::stopped) {
                lk.unlock();
                return false;  // fn destroyed outside the lock
            }
            tasks.push_back(std::move(fn));
            cv.notify_one();
            return true;
        }

        uint32_t after(uint32_t ms, Task fn) {
            if (!fn) return 0;
            std::unique_lock<std::mutex> lk(mu);
            if (state == State::stopped || state == State::stopping) {
                lk.unlock();
                return 0;
            }
            uint32_t id = nextId;
            while (id == 0 || timers.count(id)) ++id;
            nextId = id + 1;
            Timer t;
            t.due = Clock::now() + std::chrono::milliseconds(ms);
            t.seq = nextSeq++;
            t.fn = std::move(fn);
            order.emplace(t.due, t.seq, id);
            timers.emplace(id, std::move(t));
            cv.notify_one();
            return id;
        }

        void cancel(uint32_t id) {
            Task victim;
            {
                std::lock_guard<std::mutex> lk(mu);
                auto it = timers.find(id);
                if (it == timers.end()) return;
                order.erase(std::make_tuple(it->second.due, it->second.seq, id));
                victim = std::move(it->second.fn);
                timers.erase(it);
            }
        }

        void invoke(Task& fn) {
            try {
                fn();
            } catch (...) {
                int32_t hr = current_exception_hresult();
                try {
                    if (fatal) fatal(hr);
                } catch (...) {
                }
            }
        }

        void run() {
            threadId.store(GetCurrentThreadId());
            bool apartment = false;
            try {
                winrt::init_apartment(winrt::apartment_type::multi_threaded);
                apartment = true;
            } catch (...) {
            }
            for (;;) {
                Task fn;
                std::map<uint32_t, Timer> discarded;
                bool exit = false;
                {
                    std::unique_lock<std::mutex> lk(mu);
                    for (;;) {
                        if (state == State::stopping) {
                            if (!timers.empty()) {
                                discarded.swap(timers);
                                order.clear();
                            }
                            if (tasks.empty()) {
                                state = State::stopped;
                                exit = true;
                                break;
                            }
                            fn = std::move(tasks.front());
                            tasks.pop_front();
                            break;
                        }
                        auto now = Clock::now();
                        if (!order.empty() && std::get<0>(*order.begin()) <= now) {
                            uint32_t id = std::get<2>(*order.begin());
                            order.erase(order.begin());
                            auto it = timers.find(id);
                            fn = std::move(it->second.fn);
                            timers.erase(it);
                            break;
                        }
                        if (!tasks.empty()) {
                            fn = std::move(tasks.front());
                            tasks.pop_front();
                            break;
                        }
                        if (order.empty()) cv.wait(lk);
                        else cv.wait_until(lk, std::get<0>(*order.begin()));
                    }
                }
                discarded.clear();
                if (exit) break;
                invoke(fn);
                fn = nullptr;
            }
            if (apartment) winrt::uninit_apartment();
            threadId.store(0);
            SetEvent(finished.get());
        }
    };

    std::shared_ptr<Core> core_;
    std::thread thread_;
};

}  // namespace bt::svc
