# rivt for iOS (prototype)

An iPad/iPhone client for sessions on a `rivtd`. There is no local terminal:
iOS apps can't start programs.

## Build and run

Needs Xcode with an iOS simulator runtime (`xcodebuild -downloadPlatform iOS`),
CMake and Ninja.

```bash
ios/build.sh                  # first run also builds OpenSSL, FreeType, HarfBuzz
ios/build.sh run              # build, install and start in the simulator
ios/build.sh run --connect devbox --session work --debug
```

On a real iPad or iPhone (iOS 17 or later, Developer Mode on, connected by
cable the first time):

```bash
ios/build.sh device           # build, sign, install and start
```

This needs an Apple Development certificate: Xcode, Settings, Apple Accounts,
Manage Certificates. A free Apple ID will do, but then the app stops starting
after 7 days: run the command again. The first time, approve the developer on
the device under Settings, General, VPN & Device Management.

### TestFlight

Needs a paid Apple Developer account, and once: an app record in App Store
Connect (Apps, +, New App) with the bundle id `org.rivt.terminal`.

If the account's name has accented letters, also add an *Apple Distribution*
certificate in Xcode (Settings, Apple Accounts, Manage Certificates). Without
one, Xcode signs in the cloud and Apple refuses the upload with "Invalid
Signature": Xcode writes the name in another Unicode form than the certificate.

```bash
ios/build.sh testflight              # build, sign and upload
ios/build.sh testflight --no-upload  # only build-ios/testflight/rivt.ipa
```

Apple asks for each build whether it uses encryption. rivt has its own OpenSSL
for TLS, QUIC and SSH signatures (standard algorithms). Info.plist leaves
`ITSAppUsesNonExemptEncryption` out: the account's owner has to decide on that
declaration. It is the same app as the one `device` installs, so each replaces
the other.

Everything lands in `build-ios/`. The scripts use `/Applications/Xcode.app`
when `xcode-select` points at the command line tools.

## Pairing

Run `rivt pair` on a paired machine, choose *Pair with a Code* in the app,
enter the code and approve on the machine. The app is then a member of your
device set like any other device.

## How it fits together

| File | What |
|---|---|
| `app.mm` | main loop, lifecycle, device and session lists, terminal screen, key bar |
| `../src/platform/ios_backend.*` | `Platform` backend: OpenGL ES view, keyboard, touch |
| `../src/pty/pty_none.cpp` | `Pty` that never spawns |
| `ssh_keys.*` | SSH keys: Keychain storage, Touch ID / Face ID, screens |
| `simulator.entitlements` | gives the simulator build a Keychain |
| `../src/net/ssh_agent.*` | key files and the SSH agent protocol |
| `PrivacyInfo.xcprivacy` | system APIs that Apple wants a reason for |
| `Assets.xcassets`, `make-icons.sh` | app icon, drawn from `../data/rivt.svg` |
| `signing/` | empty app that `build.sh device` uses to get a provisioning profile |
| `build-deps.sh` | static OpenSSL, FreeType and HarfBuzz |

- UIKit owns the main loop. A display link calls `EventLoop::poll()` and
  renders; a dispatch source on the kqueue fd handles network data between
  frames.
- `Platform::fixed_size()` is true: the grid follows the screen. The app asks
  for its own size when it attaches and on every key or touch, so the session
  takes the size of the client used last.
- Going to the background counts as sleep and coming back as wake, so the
  desktop's reconnect code applies.

## Touch and keys

Tap focuses a pane and opens the keyboard, drag scrolls, hold and drag selects
(and copies), pinch changes the text size. The key bar has what the on-screen
keyboard lacks; *ctrl* and *alt* apply to the next key. With a hardware
keyboard the macOS Cmd shortcuts work.

## SSH keys

Programs in a session (ssh, git) can use the keys under *SSH Keys*, like agent
forwarding on the desktop. The app is its own agent: a forwarded connection
goes to `SshAgent` instead of `SSH_AUTH_SOCK`, and only signatures leave the
device.

- Import from Files or the clipboard: RSA, Ed25519 and ECDSA, OpenSSH or PEM.
  The passphrase is needed once.
- Keys are in the Keychain, on this device only, behind Touch ID, Face ID or the
  passcode. They are unlocked once per app start, or for every use with *Ask
  Every Time*. The list of keys is in items of its own without that protection:
  finding a protected item asks for Touch ID, which at start left a black screen.
- `ssh-add -D` in a session locks the keys again, for all sessions. They are
  still listed, and the next use asks for Touch ID or Face ID.
- The Keychain outlives the app: delete keys in rivt before removing it.
- iOS stops the app in the background, and the agent with it.
- The simulator doesn't enforce the Keychain protection, and in iOS 27.3 it
  can't show the paste question, so *Paste a Key* finds nothing there.

## Not done yet

- No X11.
- Marked text (Japanese, Chinese and similar input methods).
- Scrolling has no momentum; Cmd-click on links does nothing.
- Emoji and other double-width characters get one cell, so neighbours overlap.
  That is shared code: no rivt client handles them yet.
