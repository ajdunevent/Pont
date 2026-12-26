<p align="center">
  <img src="data/net.dunevent.Pont.svg" width="128" alt="Pont icon">
</p>

# Pont

**Send and receive Proton Mail in the app you already use**

<p>
<img src="data/screenshots/main.png" alt="Pont on a phone: its status, settings and accounts" width="45%">
<img src="data/screenshots/account.png" alt="Pont on a phone: one account's mail client settings" width="45%">
</p>

Pont (**P**roton **O**ver **N**ormal **T**ransports) lets you use your preferred e-mail client to read and send your Proton Mail. Sign in once, copy the settings into your mail app, and your Proton account shows up beside your others, with its end-to-end encryption intact.

## Made for mobile

Proton Mail Bridge is built for desktops. Pont does the same job in as little as ~20 MB of memory of its own while idle, so it can run all the time on a Linux phone.

- Downloads a message only when your mail app first asks about it, once, and fetches attachments only when you open them.
- Checks Proton only when your mail app asks, so it stays quiet in the background.
- A window laid out for a small screen, with copy buttons for every setting your mail app needs.

## Private and secure

- **Your mail is decrypted on your own device.** Pont unlocks your Proton keys locally and hands your mail app plain messages over a connection that never leaves it.
- **Mail you send is encrypted as Proton would encrypt it**, to Proton addresses and to anyone whose key Proton knows.
- **Mail encrypted to a key Proton does not hold**, such as your own GnuPG key, is passed on still encrypted, so your mail app can open it.
- **New keys are picked up at once.** A key you add on Proton's website is used for the next message, without restarting anything.
- **Your session stays in your keyring**, and the password your mail app uses is Pont's own, never your Proton password.
- **Only Proton's servers are trusted.** Pont checks Proton's certificate against the same pinned keys Proton's official client uses, so a network that intercepts encrypted connections cannot read your session.
- **You can check what your mail app connects to.** Pont shows its certificate's fingerprint, to compare with the one your mail app asks you to trust.

## Everything you expect

- Read, send, reply, and forward, with attachments.
- Star, mark read, move, label, archive, and delete.
- Drafts, Sent, Archive, Spam, Trash, Starred, All Mail, and all of your folders and labels. Create, rename, and delete folders and labels from your mail app.

## Always there

- Keeps running with the window closed, and can start at login.
- Picks up where it left off after a restart, without listing your whole mailbox again.
- If Proton cannot be reached, Pont keeps trying by itself.
- **Reaches Proton even where it is blocked.** With alternative routing turned on, Pont finds Proton's own proxies where direct connection isn't possible, as Proton's official client does.

## Installing

### Flatpak (recommended)

| <a href="https://ajdunevent.github.io/AJHub/"><picture><source media="(prefers-color-scheme: dark)" srcset="https://ajdunevent.github.io/AJHub/badges/button-dark.svg"><img src="https://ajdunevent.github.io/AJHub/badges/button-light.svg" alt="AJHub, published with FrogPak" height="48"></picture></a> | <a href="https://furihub.github.io/repo/"><picture><source media="(prefers-color-scheme: dark)" srcset="https://furihub.github.io/repo/badges/button-dark.svg"><img src="https://furihub.github.io/repo/badges/button-light.svg" alt="FuriHub, published with FrogPak" height="48"></picture></a> |
| --- | --- |
| x86_64 & aarch64 | aarch64 only |

## Feedback and support

Bugs and ideas are welcome in the [issue tracker](https://dev.dunevent.net/aj/Pont/issues). If you would like to support the work, [donations](https://dunevent.net/donate) are appreciated.

Pont is an independent project. It is not made, endorsed, or supported by Proton.

## AI Disclaimer

This project has relied extensively on AI-assisted development, primarily Anthropic's Claude (various models), under human direction and manual testing.

## License

Pont is free software under the GNU General Public License, version 3 or later. Much of its behavior is ported from Proton Mail Bridge, which is under the same license.
