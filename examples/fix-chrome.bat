@echo off
rem 运维脚本：给门店电脑关掉 Chrome 本地网络检查
reg add "HKLM\SOFTWARE\Policies\Google\Chrome" /v LocalNetworkAccessRestrictionsTemporaryOptOut /t REG_DWORD /d 1 /f
reg add "HKLM\SOFTWARE\Policies\Google\Chrome" /v LocalNetworkAccessRestrictionsEnabled /t REG_DWORD /d 0 /f
start chrome --disable-features=LocalNetworkAccessChecks
