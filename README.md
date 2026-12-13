# Secure Multi-Client Chat System

A client-server chat application in Java built on TCP sockets and hardened step by step: TLS encryption, salted password hashing, account lockout, rate limiting and SIEM-friendly security logging. It uses only the Java standard library.

The project started as a plain-text TCP chat (one thread per client, broadcast to everyone). This version keeps a `--insecure` mode on purpose, so the same traffic can be captured in Wireshark with and without TLS.

## Features

- Multi-client chat over TCP with a fixed thread pool (`ExecutorService`)
- Public messages, private messages, online-user list, join/leave notifications
- TLS 1.2 / 1.3 only (`SSLServerSocket` / `SSLSocket`), with hostname verification on the client
- Registration and login; passwords stored as PBKDF2-HMAC-SHA256 hashes with a random per-user salt
- Temporary account lockout after 5 failed logins
- One active session per account
- Token-bucket rate limiting, message length limit, per-IP connection limit
- Security event log in JSON Lines format
- Graceful shutdown and safe handling of abrupt client disconnects
- All limits and paths in a config file

## Architecture

```mermaid
flowchart LR
    C1[Client 1] -- TLS 1.2/1.3 --> S
    C2[Client 2] -- TLS 1.2/1.3 --> S
    C3[Client N] -- TLS 1.2/1.3 --> S

    subgraph Server process
        S[Server<br/>accept loop + per-IP limit] --> P[Thread pool]
        P --> H[ClientHandler<br/>one per connection]
        H --> A[AuthManager<br/>PBKDF2 + lockout]
        H --> R[RateLimiter<br/>token bucket]
        H --> L[SecurityLogger]
        S --> L
    end

    A --> U[(data/users.txt)]
    L --> F[(logs/security.log)]
    CFG[config/server.properties] --> S
```

Login sequence:

```mermaid
sequenceDiagram
    participant C as Client
    participant S as Server
    C->>S: TCP connect
    C->>S: TLS handshake (ClientHello ...)
    S-->>C: Certificate, key exchange
    Note over C,S: Everything below is encrypted
    C->>S: LOGIN|alice|password
    S->>S: PBKDF2(password, salt) == stored hash?
    S-->>C: OK|server|Welcome alice
    S-->>C: SYSTEM|server|alice joined the chat
    C->>S: MSG||hello
    S-->>C: MSG|alice|hello (to every user)
```

| Class | Responsibility |
|---|---|
| `Server` | Opens the (TLS) server socket, enforces connection limits, owns the thread pool and the online-user map, shuts down cleanly |
| `ClientHandler` | One per connection: authentication, then message handling |
| `AuthManager` | Registration, password hashing and verification, lockout, users file |
| `RateLimiter` | Token bucket, one instance per connection |
| `SecurityLogger` / `SecurityEvent` | JSON Lines security log |
| `ServerConfig` | Loads and validates `server.properties` |
| `Protocol` / `Message` | Message format, encoding, parsing, bounded line reading |
| `Tls` | Builds `SSLContext` objects from the keystore / truststore |
| `Client` | Console client; translates `/commands` into protocol messages |

## Protocol

Every message is one UTF-8 line:

```
TYPE|PEER|CONTENT
```

`PEER` is the other party: the **target** when the client sends, the **sender** when the server sends. `CONTENT` is always last, so it may contain `|`.

| Direction | Message | Meaning |
|---|---|---|
| C → S | `REGISTER\|<user>\|<password>` | Create an account and log in |
| C → S | `LOGIN\|<user>\|<password>` | Log in |
| C → S | `MSG\|\|<text>` | Public message |
| C → S | `PRIVATE\|<to>\|<text>` | Private message |
| C → S | `USERS\|\|` | Ask for the online list |
| C → S | `QUIT\|\|` | Leave |
| S → C | `MSG\|<sender>\|<text>` | Public message from `sender` |
| S → C | `PRIVATE\|<sender>\|<text>` | Private message received |
| S → C | `PRIVATE_SENT\|<to>\|<text>` | Confirmation to the sender |
| S → C | `USERS\|server\|a,b,c` | Online users |
| S → C | `SYSTEM\|server\|<notice>` | Join / leave / shutdown notice |
| S → C | `OK\|server\|<info>` | Authentication succeeded |
| S → C | `ERROR\|server\|<reason>` | Request refused |

Client commands:

| Command | Action |
|---|---|
| `/msg <user> <text>` | Private message |
| `/users` | List online users |
| `/help` | Show commands |
| `/quit` | Leave the chat |

## Security measures and why

| Measure | Why |
|---|---|
| TLS 1.2 / 1.3 only | Without it, passwords and messages are readable by anyone on the network path. Older versions (SSLv3, TLS 1.0/1.1) have known weaknesses and are refused. |
| Client verifies the certificate and its address (SAN) | Encryption alone does not stop a man-in-the-middle; the client must know it is talking to the real server. |
| PBKDF2-HMAC-SHA256, 600,000 iterations, 16-byte random salt per user | If the users file leaks, each guess costs the attacker 600,000 hash operations. The salt makes identical passwords produce different hashes and defeats precomputed tables. |
| Constant-time hash comparison, dummy hash for unknown users, one generic error message | Response time and wording do not reveal whether a username exists or how close a guess was. |
| Lockout after 5 failed logins (5 minutes) | Slows online password guessing to a crawl. |
| One session per account | A stolen password cannot be used silently alongside the real user. |
| Server sets the sender name | The client's claimed sender is ignored, so a user cannot post as someone else. |
| Line breaks stripped from fields; log values escaped | Prevents forging extra protocol lines or extra log entries (injection). |
| Token bucket (5 msg/s), disconnect after 20 violations in 10 s | A flooding client cannot drown the chat or the log. |
| Bounded line reader, 500-character message limit | An endless line cannot exhaust server memory. |
| Per-IP connection limit, fixed thread pool, login timeout | One host cannot take every worker thread or hold sockets open forever. |
| Security log never contains passwords or message text | Logs are often shipped to other systems and read by more people. |

### Security log

One JSON object per line in `logs/security.log`:

```json
{"timestamp":"2026-10-12T23:48:11.993+03:00","event":"ACCOUNT_LOCKED","severity":"HIGH","ip":"192.168.8.30","username":"bob","detail":"5 failed attempts, locked for 300s"}
```

Events: `SERVER_START`, `SERVER_STOP`, `REGISTER_SUCCESS`, `REGISTER_FAILED`, `LOGIN_SUCCESS`, `LOGIN_FAILED`, `ACCOUNT_LOCKED`, `DUPLICATE_LOGIN`, `LOGOUT`, `DISCONNECT_ABRUPT`, `AUTH_TIMEOUT`, `TLS_HANDSHAKE_FAILED`, `CONNECTION_REJECTED`, `RATE_LIMIT_EXCEEDED`, `MESSAGE_TOO_LONG`, `KICKED`.

## Getting started

Requires JDK 22 or newer (developed on JDK 25). Commands are for Windows; run them from the project folder.

### 1. Build

```
build.bat
```

### 2. Create the keystore and truststore

```
gen-certs.bat 192.168.1.10
```

Replace the address with the server's LAN IP (`ipconfig`). The script runs three `keytool` commands:

```
rem 1) Key pair + self-signed certificate; the SAN lists every address clients may dial
keytool -genkeypair -alias chatserver -keyalg RSA -keysize 2048 -validity 365 ^
  -storetype PKCS12 -keystore certs\server-keystore.p12 -storepass changeit ^
  -dname "CN=SecureChat Server" -ext "SAN=dns:localhost,ip:127.0.0.1,ip:192.168.1.10"

rem 2) Export the public certificate only
keytool -exportcert -alias chatserver -keystore certs\server-keystore.p12 -storepass changeit ^
  -rfc -file certs\server-cert.pem

rem 3) Import it into the truststore used by clients
keytool -importcert -alias chatserver -file certs\server-cert.pem -storetype PKCS12 ^
  -keystore certs\client-truststore.p12 -storepass changeit -noprompt
```

`server-keystore.p12` holds the private key and stays on the server. Copy only `client-truststore.p12` into the `certs` folder on each client machine. `changeit` is a demo password. To use your own, pass it as the second argument, set the `CHAT_KEYSTORE_PASSWORD` environment variable on the server, and put the same value in `truststore_password` in `config/client.properties` on every client.

### 3. Run

```
java -cp out securechat.server.Server
java -cp out securechat.client.Client 192.168.1.10 9090
```

Plain-text mode for the Wireshark comparison (both sides need the flag):

```
java -cp out securechat.server.Server --insecure
java -cp out securechat.client.Client --insecure 192.168.1.10 9090
```

Settings are in [config/server.properties](config/server.properties).

## Testing

| Scenario | Steps | Expected |
|---|---|---|
| Several clients | Log in from 3 terminals / 2 machines, send public and private messages | Everyone sees public messages; only the target sees a private one |
| Lockout | Enter a wrong password 5 times for an existing user | `Account locked for 300 seconds`; `ACCOUNT_LOCKED` in the log; the correct password is refused until the lock expires |
| Duplicate login | Log in with the same account from a second machine | `This account is already logged in from another device` |
| Rate limiting | Paste 30 lines into the client at once | First 5 delivered, the rest dropped with an error; disconnected after 20 violations |
| Long message | Send more than 500 characters | `Message too long` |
| Abrupt disconnect | Close a client window or pull its network | Others see `left the chat`; log shows `DISCONNECT_ABRUPT`; server keeps running |
| Connection limit | Open a 6th client from the same machine | Rejected; `CONNECTION_REJECTED` in the log |
| Graceful shutdown | Press Ctrl+C in the server | Clients see `Server is shutting down`; log shows `SERVER_STOP` |

Client output for three of these scenarios:

![Account lockout](docs/screenshots/04-account-lockout.png)

![Rate limiting](docs/screenshots/05-rate-limiting.png)

![Duplicate login refused](docs/screenshots/06-duplicate-login.png)

## Wireshark comparison

The same session (log in, send one message) was captured twice on the loopback adapter with `tshark`, Wireshark's command-line tool, using the capture filter `tcp port 9090`. The raw captures are in [docs/captures](docs/captures) and open in Wireshark. The password in them belongs to a throwaway demo account.

| | Plain text (`--insecure`) | TLS 1.3 |
|---|---|---|
| Packets containing the username or password | 5 | 0 |

**Without TLS (`--insecure`)** the login line, including the password, is readable in *Follow TCP Stream*:

![Plain-text login visible in Wireshark](docs/screenshots/01-plaintext-login.png)

**With TLS** the capture shows the handshake followed only by encrypted `Application Data` records:

![TLS handshake](docs/screenshots/02-tls-handshake.png)

![Encrypted stream](docs/screenshots/03-tls-encrypted-stream.png)

## Limitations

- The certificate is self-signed and distributed by hand; there is no CA or revocation.
- Lockout counters are in memory and reset when the server restarts. Lockout by username also lets an attacker lock a real user out on purpose.
- Blocking I/O with one worker thread per connection; a very slow client can delay a broadcast.
- The server can read all messages (no end-to-end encryption) and keeps no message history.
- Registration is open and not throttled beyond the per-connection attempt limit, and it reveals whether a username is taken.
- No log rotation.

## Future improvements

- Non-blocking I/O (NIO) or virtual threads, with per-client outgoing queues
- Mutual TLS (client certificates)
- Lockout that combines username and source IP, persisted across restarts
- Chat rooms and message history
- Forwarding the security log to a SIEM (e.g. Splunk or Elastic) with sample detection rules
- Automated tests

## About

Built by **Osama Dakhel Alsuhaymi** for CPIT-630 (TCP/IP Programming), MSc in Information Technology, King Abdulaziz University, 2026.

[LinkedIn](https://www.linkedin.com/in/osama43)
