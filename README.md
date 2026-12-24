<p align="center"><img src="docs/logo.png" width="112" alt=""></p>
<h1 align="center">Aftermark</h1>
<p align="center">Get a receipt for what any program changed on your computer.<br>For Windows and Linux.</p>
<p align="center"><a href="https://github.com/ironbabatekkral/aftermark/releases/latest"><b>Download</b></a> · <a href="#command-line">Command line</a> · <a href="#sandbox">Sandbox</a> · <a href="#limits">Limits</a></p>

![The Aftermark app showing the receipt of a demo installer, with three things worth a look](docs/app.png)

Aftermark looks at your computer, runs a program, looks again and prints the difference: new, changed and removed files, installed programs, startup entries, services, drivers, scheduled tasks, firewall rules, root certificates, `PATH` entries and more. It also lists the servers the program connected to and points out what deserves a second look.

**By default the program runs for real, with the access you give it.** Add `--sandbox` to run it in a [sandbox](#sandbox) instead.

## Download

Get it from the [latest release](https://github.com/ironbabatekkral/aftermark/releases/latest).

- **Windows 10 or 11, 64-bit:** unpack the zip anywhere. The programs are not signed, so SmartScreen may warn you the first time.
- **Linux, x86-64:** unpack the archive and copy `aftermark` and `aftermark-gui` to `/usr/local/bin`. The command line tool runs on any distribution. The desktop app needs glibc 2.39 or later (Ubuntu 24.04, Fedora 40, Debian 13), a Vulkan driver and `libxkbcommon-x11`.

## Command line

```console
aftermark run -- setup.exe
aftermark run -- sudo apt install cowsay
aftermark run --title "npm install" --png receipt.png -- npm install
aftermark list
aftermark show 1 --all
aftermark risks 1         # what is worth a look, and every connection
aftermark undo 1          # preview only
aftermark undo 1 --yes
aftermark restore 1
```

The current folder is included, so it works for project tools as well as installers. `--watch FOLDER` adds a folder. `--only FOLDER` looks at that folder and nothing else on disk, which is much faster.

`run` returns the program's exit code (codes above 255 become 1) and prints the receipt to standard error.

## Desktop app

Run `aftermark-gui`, then drop a program on the window: an `.exe`, `.msi`, `.bat` or `.cmd` file on Windows, any executable file on Linux. It is built with [GPUI](https://gpui.rs), the UI framework behind the Zed editor.

![The start screen, with a large area to drop a program on](docs/start.png)

![Choosing between running on this PC and in the sandbox](docs/choose.png)

**Save image** turns a receipt into a picture you can share:

<img src="docs/receipt.png" width="420" alt="A receipt saved as an image">

## Risks and connections

Each receipt is checked against a fixed set of rules:

| Level | Examples |
|---|---|
| Warning | New root certificate, new setuid program, changed hosts file, changed proxy, new driver, Windows Defender exclusion |
| Check | Startup entry, service, scheduled task, firewall rule, unsigned executable, plain HTTP, unusual port, open port, use of PowerShell and similar tools |
| Info | HTTPS connections, `PATH` and environment variable changes |

**This is not an antivirus.** Honest programs trigger some of these, and a clean receipt does not prove a program is safe.

For connections, Aftermark shows the process, address and port. On Windows, site names come from the DNS cache, which recent versions only show to administrators. Without them, and on Linux, `aftermark risks 1 --lookup` or **Look up names** asks DNS who an address belongs to. That often gives a hosting company's server name, or nothing. It cannot see page addresses or what was sent. Connections are sampled about 20 times a second, so very short ones can be missed. UDP is not covered, which includes HTTP/3. Several names can share one address, so treat the name as a best guess.

## Sandbox

```console
aftermark run --sandbox -- tool.exe
aftermark run --sandbox --no-network -- tool.exe
aftermark run --sandbox --bring my-project -- node build.js
```

The desktop app has a **Run in sandbox** button. There is nothing to install on Windows. Inside, the program:

- cannot read your files, and does not get your environment variables
- can go online unless you use `--no-network`
- leaves nothing behind: whatever it writes is deleted afterwards

Only the program file is copied in. `--bring` copies a folder too and starts there. The two systems differ in what they allow:

| | Windows | Linux |
|---|---|---|
| Built on | AppContainer, as for Store apps | Namespaces, overlayfs, seccomp |
| Writing to system folders | Fails | Seems to work, and goes on the receipt |
| Installers | Mostly do not work | Many work, including `dpkg -i` |
| Programs with windows | Work | Not supported yet |
| Refused | `.msi`, programs built for a fixed memory address (7-Zip's installer, for example) | Running it as root |

Programs that ask for administrator rights start without them, so they usually stop with an error.

A sandbox is weaker than a virtual machine, because the program shares your system's kernel. For real malware, use a virtual machine. On Windows the program also shares your screen. On Linux with the network on, it can reach services on your own computer, and on kernels before 6.12 that can include the X server.

### Linux setup

The sandbox needs kernel 5.12 or later with user namespaces, and a disk that supports overlays, such as ext4 or btrfs. Ubuntu 24.04 and later block user namespaces for ordinary programs. To allow them for Aftermark in `/usr/local/bin`:

```console
sudo cp packaging/apparmor/aftermark /etc/apparmor.d/
sudo apparmor_parser -r /etc/apparmor.d/aftermark
```

## What undo does

- Moves files the run added into quarantine. It never deletes them, and `restore` puts them back.
- Skips files that changed after the run.
- Skips loose files in shared folders, because another program may own them. `--all` includes them.
- Stops if the run installed a program, service or driver. Use that program's own uninstaller, or `--force`.
- Does not bring back changed or removed files, and does not touch the registry.

## Limits

- Anything else running at the same time can show up on the receipt. Close other apps for a cleaner one.
- On Windows it looks at Program Files, ProgramData, AppData, the desktop and the top level of your user folder. On Linux: `/usr`, `/opt`, `/etc`, `~/.config`, `~/.local`, the desktop and the top level of your home. Changes elsewhere, such as `C:\Windows` or `/var/lib`, are missed.
- Signatures are checked on Windows only.
- Temp folders, browser profiles and some Windows caches are left out because they change all the time.
- A file created and deleted during the run leaves no trace.
- When a program asks for administrator rights or uses `sudo`, some of its child processes can be missed. Windows Defender exclusions are only visible to administrators. Start Aftermark as administrator to cover both.
- Work done by a Windows service on the program's behalf, such as most of an `.msi` install, shows up in the file and settings changes but not in the connections.

## Privacy

Aftermark makes no network requests unless you ask it to look up names. Receipts are stored in `%LOCALAPPDATA%\Aftermark` or `~/.local/share/Aftermark` and include the full command line, so avoid passing secrets as arguments. Values of environment variables and proxy settings are never stored. Receipt images list the servers a program connected to. Receipt images shorten your user folder to `~`.

## Build

Needs [Rust](https://rustup.rs). The right version is picked up from `rust-toolchain.toml`.

- **Windows:** the Visual Studio C++ build tools.
- **Linux:** on Debian and Ubuntu, `sudo apt install g++ cmake pkg-config libxkbcommon-x11-dev libwayland-dev libx11-xcb-dev libfontconfig-dev`. The command line tool alone needs only a C linker: `cargo build --release -p aftermark-cli`.

```console
cargo build --release
```

The programs end up in `target/release`.

## License

[MIT](LICENSE). The bundled [Departure Mono](https://departuremono.com) font is under the [SIL Open Font License](crates/aftermark-core/assets/DepartureMono-LICENSE.txt).
