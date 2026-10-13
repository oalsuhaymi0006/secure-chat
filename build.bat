@echo off
rem Compiles everything into the "out" folder. -sourcepath lets javac find the other classes.
javac -encoding UTF-8 -d out -sourcepath src src\securechat\server\Server.java src\securechat\client\Client.java
if errorlevel 1 exit /b 1
echo Build OK
