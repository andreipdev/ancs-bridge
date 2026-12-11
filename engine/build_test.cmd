@echo off
rem Engine: build and run the offline tests (fake phone, fake time, in-memory store).
call "%~dp0..\tools\test_suite.cmd" engine engine_test
