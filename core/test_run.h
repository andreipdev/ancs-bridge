// Minimal test harness shared by the offline test suites.
#pragma once
#include <string>
#include <vector>

namespace bridge {

struct TestRun {
    int passed = 0;
    std::vector<std::string> failures;
    void check(bool cond, const char* name) {
        if (cond) ++passed;
        else failures.emplace_back(name);
    }
};

}  // namespace bridge
