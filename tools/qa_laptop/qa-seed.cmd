@echo off
rem The QA rollover seed tool (INSTRUCTIONS.md, part 2). Runs as the Windows
rem user who types it, against STAGING only. Example:  qa-seed status
node "%~dp0dev\VIRULE\virule-client\tools\qa_rollover_seed.mjs" %*
