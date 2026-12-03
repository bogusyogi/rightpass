# Interface mockups

Three sets of mockups for the same product, from three assistants. They sit side by side so you can compare them. None is a working password manager, and all data in them is invented.

| Folder | From | What it is | Needs a network? |
| --- | --- | --- | --- |
| `claude/` | Claude | `RightPass_Mockups_Claude.html`. Ten static screens: web vault (unlocked, and signing in on a new browser), macOS vault, Windows 11 agents and approvals, desktop Quick Access, three iOS screens and two Android screens | Only for the Inter and JetBrains Mono fonts. It falls back to system fonts without one |
| `gemini/` | Gemini | One HTML file. A product site and web vault, plus Windows 11, macOS, iOS and Android views behind a tab bar, with a password generator and a light and dark switch | Yes. It loads Tailwind and its fonts from the network, and will look unstyled offline |
| `gpt/RightPass_UI/` | GPT | `index.html` with its own `README.md`. An interactive prototype of the website, web vault and all four apps, with fictional data held in memory | No |

You sent the last two as "from Gemini and GPT". The folders follow that order: the single HTML file is filed under Gemini and the zip under GPT. Both are included exactly as you sent them, byte for byte, apart from the upload prefix removed from the Gemini file's name.

## How to open them

Unzip the pack and open each HTML file in a browser. On a phone, the desktop screens are small, so a wide display is better. The GPT prototype needs JavaScript and may not run inside a file previewer.

## How they differ

- **Visual language.** The Claude and Gemini sets both use the warm alabaster look of the Prana identity file. The GPT set proposes its own forest-green look and says so in its README.
- **Interactivity.** The GPT set is a working click-through. The Gemini set switches between platforms and has a few live controls. The Claude set is static.
- **Which version of the design they follow.** The Claude set follows version 2 of this pack. The GPT README says it follows version 1 with the stricter agent boundary from the R3 review, which matches version 2 on that point. The Gemini set describes agents calling `run_profile` through MCP in its trust-lanes section. Version 2 removed that tool, so treat that panel as out of date.

## What was and was not checked

- The Claude file was rendered in headless Chrome at desktop and phone widths. No screen overflows its frame, and there were no script errors. It was not tested in Safari or Firefox.
- The Gemini and GPT files were skimmed, not read line by line. Their visible text, headings and external links were extracted, and both were searched for network calls. Neither sends data anywhere. The Gemini file fetches Tailwind and fonts. The GPT file fetches nothing.
- Neither of those two was rendered or tested here.

## The Claude screens that carry a design point

| Screen | The point it makes |
| --- | --- |
| Web vault, unlocked | A browser session says what it is. A login shows the exact origin it fills on and which agent may use it |
| Web vault, new browser | Signing in and unlocking are separate steps. Unlock is by approval on a trusted device, or with the password and Emergency Kit |
| macOS, vault | Three places a login can fill: the system provider, the browser extension, and Quick Access |
| Windows 11, agents and approvals | One request waits for Windows Hello, bound to one action, host, method and path. A kill switch and redacted receipts sit beside it |
| Desktop, Quick Access | Names the verified target app and fills once |
| iOS, AutoFill | Only the exact origin matches. A look-alike login is refused by name |
| iOS, agent approval | The agent gets one typed action, once. It never sees the password |
| Android, passkey sign-in | Android draws the sheet. RightPass supplies the passkey for a verified app |

The iOS and Android vault lists make up the ten. The same ten screens are also on an editable design canvas. Its link is in the chat where this pack was delivered.

OS-owned surfaces, such as the Android Credential Manager sheet and the Windows Hello prompt, are drawn here only to show the flow. A real build uses the platform's own components.
