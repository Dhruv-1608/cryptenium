@echo off
REM Cryptenium end-to-end test suite (Windows / cmd).
REM Runs in an isolated test home so the real user vault is never touched.
setlocal
set "FAILED=0"

if "%1"=="" ( set "EXE=..\build\cryptenium.exe" ) else ( set "EXE=%1" )
if not exist "%EXE%" ( echo ERROR: executable not found: %EXE% & exit /b 1 )

set "TESTHOME=%CD%\testhome"
if exist "%TESTHOME%" rmdir /s /q "%TESTHOME%"
mkdir "%TESTHOME%"
set "USERPROFILE=%TESTHOME%"

echo === 1. init (expect success) ===
(echo secret123 & echo secret123) | "%EXE%" init >nul 2>&1
if errorlevel 1 ( echo FAIL: init & set /a FAILED+=1 ) else ( echo PASS )

echo === 2. init again (expect already exists, exit 0) ===
(echo secret123 & echo secret123) | "%EXE%" init >nul 2>&1
if errorlevel 1 ( echo FAIL: init-again & set /a FAILED+=1 ) else ( echo PASS )

echo === 3. add github (expect success) ===
echo secret123 | "%EXE%" add --service github --username alice --password hunter2 >nul 2>&1
if errorlevel 1 ( echo FAIL: add & set /a FAILED+=1 ) else ( echo PASS )

echo === 4. add gmail generated (expect success) ===
echo secret123 | "%EXE%" add --service gmail --username bob --generate --length 20 --symbols >nul 2>&1
if errorlevel 1 ( echo FAIL: add-gen & set /a FAILED+=1 ) else ( echo PASS )

echo === 5. list contains both entries ===
echo secret123 | "%EXE%" list > list_test.txt 2>&1
findstr /c:"github (alice)" list_test.txt >nul && findstr /c:"gmail (bob)" list_test.txt >nul
if errorlevel 1 ( echo FAIL: list & set /a FAILED+=1 ) else ( echo PASS )

echo === 6. wrong password rejected ===
echo nope | "%EXE%" list >nul 2>&1
if not errorlevel 1 ( echo FAIL: wrong-password & set /a FAILED+=1 ) else ( echo PASS )

echo === 7. delete github confirmed (expect success) ===
(echo secret123 & echo y) | "%EXE%" delete --service github --username alice >nul 2>&1
if errorlevel 1 ( echo FAIL: delete-y & set /a FAILED+=1 ) else ( echo PASS )

echo === 8. delete gmail cancelled (expect no delete) ===
(echo secret123 & echo n) | "%EXE%" delete --service gmail --username bob >nul 2>&1
if errorlevel 1 ( echo FAIL: delete-n & set /a FAILED+=1 ) else ( echo PASS )

echo === 9. generate (expect success) ===
"%EXE%" generate --length 24 --symbols >nul 2>&1
if errorlevel 1 ( echo FAIL: generate & set /a FAILED+=1 ) else ( echo PASS )

echo === 10. version (expect success) ===
"%EXE%" version >nul 2>&1
if errorlevel 1 ( echo FAIL: version & set /a FAILED+=1 ) else ( echo PASS )

echo === 11. update password (expect success) ===
(echo secret123 & echo y) | "%EXE%" update --service gmail --username bob --password newpass123 >nul 2>&1
if errorlevel 1 ( echo FAIL: update & set /a FAILED+=1 ) else ( echo PASS )

echo === 12. search finds entry ===
echo secret123 | "%EXE%" search gmail > search_test.txt 2>&1
findstr /c:"gmail (bob)" search_test.txt >nul
if errorlevel 1 ( echo FAIL: search & set /a FAILED+=1 ) else ( echo PASS )

echo === 13. audit runs and flags weak password ===
echo secret123 | "%EXE%" audit > audit_test.txt 2>&1
findstr /c:"gmail (bob)" audit_test.txt >nul
if errorlevel 1 ( echo FAIL: audit & set /a FAILED+=1 ) else ( echo PASS )

echo === 14. status reports entry count ===
"%EXE%" status > status_test.txt 2>&1
findstr /c:"Entries:       1" status_test.txt >nul
if errorlevel 1 ( echo FAIL: status & set /a FAILED+=1 ) else ( echo PASS )

echo === 15. export produces JSON (redacted) ===
echo secret123 | "%EXE%" export --out export_test.json --redacted >nul 2>&1
findstr /c:"cryptenium-export" export_test.json >nul 2>&1
if errorlevel 1 ( echo FAIL: export & set /a FAILED+=1 ) else ( echo PASS )

echo === 16. import restores entry into new vault ===
(echo secret456 & echo secret456) | "%EXE%" init --vault imported_vault.dat >nul 2>&1
echo secret456 | "%EXE%" import --in export_test.json --vault imported_vault.dat >nul 2>&1
echo secret456 | "%EXE%" list --vault imported_vault.dat > import_test.txt 2>&1
findstr /c:"gmail (bob)" import_test.txt >nul
if errorlevel 1 ( echo FAIL: import & set /a FAILED+=1 ) else ( echo PASS )

echo === 17. rekey changes master password ===
(echo secret123 & echo newmaster99 & echo newmaster99) | "%EXE%" rekey >nul 2>&1
echo newmaster99 | "%EXE%" list > rekey_ok.txt 2>&1
set "REKEY_OK=%ERRORLEVEL%"
echo secret123 | "%EXE%" list >nul 2>&1
set "OLD_OK=%ERRORLEVEL%"
if not "%REKEY_OK%"=="0" ( echo FAIL: rekey-new-password & set /a FAILED+=1 ) else if "%OLD_OK%"=="0" ( echo FAIL: rekey-old-password-accepted & set /a FAILED+=1 ) else ( echo PASS )

echo === 18. get --show prints password ===
echo newmaster99 | "%EXE%" get --service gmail --username bob --show > get_test.txt 2>&1
findstr /c:"newpass123" get_test.txt >nul
if errorlevel 1 ( echo FAIL: get-show & set /a FAILED+=1 ) else ( echo PASS )

echo.
if "%FAILED%"=="0" ( echo ALL TESTS PASSED ) else ( echo %FAILED% TESTS FAILED )
del /q list_test.txt search_test.txt audit_test.txt status_test.txt export_test.json import_test.txt rekey_ok.txt get_test.txt imported_vault.dat 2>nul
exit /b %FAILED%
