@echo off
rem Creates the server keystore and the client truststore with keytool (ships with the JDK).
rem Usage: gen-certs.bat <server-LAN-IP> [password]
rem Example: gen-certs.bat 192.168.1.10

if "%~1"=="" (
    echo Usage: gen-certs.bat ^<server-LAN-IP^> [password]
    echo Find the IP with: ipconfig
    exit /b 1
)
set SERVER_IP=%~1
set PASS=%~2
if "%PASS%"=="" set PASS=changeit

if not exist certs mkdir certs
del /q certs\server-keystore.p12 certs\server-cert.pem certs\client-truststore.p12 2>nul

rem 1) Key pair + self-signed certificate. The SAN lists every address clients may dial.
keytool -genkeypair -alias chatserver -keyalg RSA -keysize 2048 -validity 365 ^
  -storetype PKCS12 -keystore certs\server-keystore.p12 -storepass %PASS% ^
  -dname "CN=SecureChat Server" -ext "SAN=dns:localhost,ip:127.0.0.1,ip:%SERVER_IP%"
if errorlevel 1 exit /b 1

rem 2) Export only the public certificate (no private key).
keytool -exportcert -alias chatserver -keystore certs\server-keystore.p12 -storepass %PASS% ^
  -rfc -file certs\server-cert.pem
if errorlevel 1 exit /b 1

rem 3) Import that certificate into the truststore the clients use.
keytool -importcert -alias chatserver -file certs\server-cert.pem -storetype PKCS12 ^
  -keystore certs\client-truststore.p12 -storepass %PASS% -noprompt
if errorlevel 1 exit /b 1

echo.
echo Done. Keep certs\server-keystore.p12 on the server only.
echo Copy certs\client-truststore.p12 to the certs folder on every client machine.
