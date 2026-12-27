# Root SSH from the command line

How to get a root shell on the phone over USB using only a Mac terminal. Nothing is tapped on the phone except trusting the computer once.

Written from the setup on an iPhone 11 Pro (iPhone12,3), iOS 27.2 (24B119). Replace `<UDID>`, `<bundle id>` and the key path with your own.

## What ends up where

| Piece | Location |
|---|---|
| SSH server | `openssh` from Procursus, installed under `/var/jb` |
| Server start | `/var/jb/Library/LaunchDaemons/com.openssh.sshd.plist`, loaded by launchd after each jailbreak |
| Server port | 22 on the phone, on every interface including Wi-Fi (see step 6) |
| Root's home | `/var/jb/var/root` (not `/var/root`) |
| Mobile's home | `/var/jb/var/mobile` (not `/var/mobile`) |
| Authorized keys | `<home>/.ssh/authorized_keys`, mode 600, directory mode 700 |
| Mac side | `iproxy` forwarding `127.0.0.1:2224` to phone port 22 |

The two home paths are the step that goes wrong most. sshd reads the home directory from `/var/jb/etc/passwd`, which points into `/var/jb`. A key written to `/var/root/.ssh` is ignored and the login is refused.

## Tools on the Mac

- Xcode command line tools, for `xcrun devicectl`
- `libimobiledevice` and `libusbmuxd` (Homebrew), for `iproxy` and `idevicecrashreport`
- A signed build of this app installed on the phone (see `IPHONE12-3.md`)

## 1. Make a key

```sh
ssh-keygen -t ed25519 -f ~/.ssh/iphone_lab_ed25519 -N ""
```

Login is by key only. No password is ever set or typed.

## 2. Jailbreak and install the server in one launch

The app has a switch that runs one shell command as root during the jailbreak, before userspace restarts. That is the only way to run a root command on a phone that has no shell yet.

```sh
KEY=$(cat ~/.ssh/iphone_lab_ed25519.pub)
xcrun devicectl device process launch --console --terminate-existing --timeout 900 \
  --device <UDID> <bundle id> \
  --lab-auto-jailbreak \
  --lab-pre-reboot-exec "export PATH=/var/jb/usr/bin:/var/jb/bin:/var/jb/usr/sbin:/var/jb/sbin; \
apt-get install -y openssh; \
for h in /var/jb/var/root /var/jb/var/mobile; do mkdir -p \$h/.ssh; echo '$KEY' > \$h/.ssh/authorized_keys; chmod 700 \$h/.ssh; chmod 600 \$h/.ssh/authorized_keys; done; \
chown -R 0:0 /var/jb/var/root/.ssh; chown -R 501:501 /var/jb/var/mobile/.ssh"
```

Run it in the background with output sent to a log file. The console connection drops when userspace restarts; that is normal.

What to look for in the log:

- `LAB_PRE_REBOOT_EXEC status=0`: the command ran and succeeded.
- `CRED_RESTORE ... MATCH`: the app's credential was put back exactly.
- `FINALIZE jbctl exited status=0`: the userspace restart was started.

The command runs through `/var/jb/bin/sh` with a nearly empty `PATH`, which is why the first line sets one.

The command must not run on the app's main thread. An early build did the package install there and iOS killed the app for being unresponsive. In this fork the whole finalize step runs on a background queue.

## 3. Forward the port

```sh
iproxy -u <UDID> -s 127.0.0.1 2224:22
```

Always pass `-s 127.0.0.1`. Without it `iproxy` listens on every network interface, and anyone on the same Wi-Fi can reach the phone's root login.

To keep the forward running across logins, use a LaunchAgent at `~/Library/LaunchAgents/<label>.plist`:

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>lab.iphone.iproxy</string>
	<key>ProgramArguments</key>
	<array>
		<string>/opt/homebrew/bin/iproxy</string>
		<string>-u</string>
		<string>UDID-GOES-HERE</string>
		<string>-s</string>
		<string>127.0.0.1</string>
		<string>2224:22</string>
	</array>
	<key>RunAtLoad</key>
	<true/>
	<key>KeepAlive</key>
	<true/>
</dict>
</plist>
```

```sh
launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/lab.iphone.iproxy.plist
```

## 4. SSH config

Add to `~/.ssh/config`:

```
Host iphone11
    HostName 127.0.0.1
    Port 2224
    User root
    IdentityFile ~/.ssh/iphone_lab_ed25519
    IdentitiesOnly yes
    HostKeyAlias iphone11-usb
    UserKnownHostsFile ~/.ssh/iphone11_known_hosts
    StrictHostKeyChecking yes

Host iphone11-mobile
    HostName 127.0.0.1
    Port 2224
    User mobile
    IdentityFile ~/.ssh/iphone_lab_ed25519
    IdentitiesOnly yes
    HostKeyAlias iphone11-usb
    UserKnownHostsFile ~/.ssh/iphone11_known_hosts
    StrictHostKeyChecking yes
```

`HostKeyAlias` with its own known-hosts file stops `127.0.0.1` from clashing with other devices forwarded on other local ports.

Record the phone's host key once, then connect:

```sh
ssh-keyscan -p 2224 127.0.0.1 | sed 's/^\[127.0.0.1\]:2224/iphone11-usb/' >> ~/.ssh/iphone11_known_hosts
ssh iphone11 'id -u; uname -r'
```

Expected output is `0` and the kernel version.

## 5. After every reboot

The jailbreak does not survive a full reboot. The packages, keys and server configuration do. To get the shell back, run the app again; no install step is needed:

```sh
xcrun devicectl device process launch --console --terminate-existing --timeout 900 \
  --device <UDID> <bundle id> --lab-auto-jailbreak
```

Wait about a minute after the phone boots before launching. About 40 seconds after `FINALIZE jbctl exited status=0`, `ssh iphone11` works again.

## 6. Close the Wi-Fi side

The `openssh` package's defaults are wider than this setup needs. Check them:

```sh
ssh iphone11 '/var/jb/usr/sbin/sshd -T | grep -E "^(passwordauthentication|kbdinteractiveauthentication|permitrootlogin) "'
```

Out of the box the server accepts passwords, and launchd listens for it on port 22 on every interface. So it is reachable from the Wi-Fi network, not only through USB, and the `mobile` account can be tried with a password. Root has no password set under `/var/jb`, so root is key only already.

This part was not applied on the test phone; it is the standard way to tighten it.

Keys only: add to `/var/jb/etc/ssh/sshd_config`:

```
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin prohibit-password
```

The server is started by launchd for each connection, so the change applies to the next login with no restart. Keep your current session open and test a second login before closing it.

USB only: the listening address belongs to launchd, not to `sshd_config`. It is the `Sockets` entry in `/var/jb/Library/LaunchDaemons/com.openssh.sshd.plist`. Adding `SockNodeName` with the value `127.0.0.1` there limits it to loopback, which is where `iproxy` connections arrive. The daemon has to be reloaded, or the phone re-jailbroken, for that to take effect.

## Running a root command without SSH

On a phone that is already jailbroken, this runs one root command and prints its output to the console:

```sh
xcrun devicectl device process launch --console --terminate-existing --timeout 120 \
  --device <UDID> <bundle id> --lab-root-exec 'id; ls /var/jb'
```

It works by asking the jailbreak server to lend the app launchd's credential for the duration of the command. It is useful for fixing a broken SSH setup, for example a key in the wrong home.

## Problems and causes

| Symptom | Cause |
|---|---|
| `Permission denied (publickey)` | Key written to `/var/root/.ssh` or `/var/mobile/.ssh`. Use the `/var/jb/var/...` homes. Also check modes 700 and 600 and the owner. |
| `Connection reset by peer` right after a jailbreak | Userspace is still restarting. Wait 30 to 60 seconds. |
| `Connection refused` | The phone was rebooted and is not jailbroken, or `iproxy` is not running. |
| Host key changed warning | The phone was restored or `openssh` was reinstalled. Remove the old line from the dedicated known-hosts file and scan again. |
| A tool you copied to the phone exits with 137 | It is not signed in a way the jailbreak accepts. Sign with `ldid -Cadhoc -S<entitlements>`; plain `ldid -S` is not enough. |
| A daemon dies with `SIGKILL - CODESIGNING` after you update a file | A loaded binary was overwritten in place. Copy to a temporary name and `mv` it over the old one. |
| App killed during `--lab-pre-reboot-exec` | The command ran on the main thread (old builds only). |

## Things not to do

- Do not attach a debugger to the app during a run. It changes timing and the exploit fails in ways that look like real bugs.
- Do not start a second `devicectl` launch while one is running. Two runs on one phone corrupt each other.
- Do not bind `iproxy` to all interfaces.
- Do not set a root password as a shortcut. Key login is enough and nothing needs to be typed.
