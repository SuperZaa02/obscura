# Obscura client

Obscura's client is a Tauri v2 application with a React/Vite frontend. It targets Windows desktop
and Android from the same project boundary and keeps the UI responsive from narrow phones through
wide desktop windows.

## Development

```sh
npm install
npm run dev       # browser UI
npm run tauri dev # Tauri desktop shell
```

For native Windows builds, `npm run tauri build` runs the Tauri bundle command. The URL is embedded
in the production asset; changing it requires rebuilding the frontend/native package.

The server WebSocket URL is embedded at build time. It defaults to
`ws://127.0.0.1:18080/ws` for the local Docker deployment. To build for a different server, set
`OBSCURA_SERVER_URL` before building:

```powershell
$env:OBSCURA_SERVER_URL = 'wss://chat.example.com/ws'
npm run build
npm run tauri build
```

There is no demo mode or fake local conversation. Authentication, user lookup, and conversation
creation use the configured server with binary Protobuf WebSocket frames. Message sending remains
disabled until audited client-side E2EE and OS-backed key storage are integrated; ciphertext is not
presented as readable message text.

## Tauri targets

```sh
npm run tauri build                 # Windows installer/bundle on Windows
npm run tauri android init          # first Android project generation
npm run tauri android dev           # Android development
npm run tauri android build         # Android APK/AAB build
```

Android builds require the Android SDK/NDK and Java toolchain configured for Tauri. Windows builds
require the normal WebView2 and Rust desktop prerequisites.

Future client responsibilities:

- Generate and manage all private identity/session keys locally.
- Use an established, reviewed E2EE protocol implementation; do not invent a ratchet or group key scheme.
- Store private keys only using OS-backed secure storage: Windows Credential Manager/DPAPI, macOS Keychain, or Linux Secret Service.
- Communicate with the server using binary Protobuf `Envelope` frames over WebSocket.
- Never put secrets, key material, or plaintext message content in logs or ordinary app databases.

See `shared/proto/v1/obscura.proto` and `docs/protocol.md` for the wire contract.

The server never accepts a private key field. Public key/prekey registration and claim operations
are present in the shared contract; the client must sign, validate, and verify their trust context
using its selected reviewed E2EE protocol. Server acceptance is not proof of key authenticity.
