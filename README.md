
MiniPass Vault v1.0.0

MiniPass Vault is a portable, single-file Windows desktop password manager built with PowerShell and Windows Forms. It operates completely offline and supports both a standalone dual-encrypted binary file format (.vault) and a SQLite database backend (.s3db).

Core Features


🔐 Cryptography & Security

• Per-Field Authenticated Encryption: Every field (title, username, UPN, password, URL, 2FA secret, notes, custom fields, attachments, and history) is individually encrypted using AES-256 with unique random IVs and HMAC-SHA256 integrity tags (Encrypt-then-MAC).
• Dual-Layer .vault Format: A standalone, zero-DLL binary format that encrypts every field in memory and wraps the entire serialized vault in a second AES-256 + HMAC-SHA256 envelope on disk.
• SQLite .s3db Support & Migration: Optional SQLite storage with a built-in one-click migration tool (File -> Migrate SQLite to Encrypted File).
• Key Derivation & Local Certificate: Derives keys via PBKDF2-HMAC-SHA256 (100,000 iterations) paired with an encrypted local X.509 PFX certificate.
• Windows Hello for Business (WHFB) Integration: Optional biometric/PIN unlock backed by Windows DPAPI (CurrentUser scope).
• Memory Hygiene & Auto-Locking: Wipes keys from memory upon locking, automatically clears the clipboard on a 1-second countdown, locks on idle timeout, and supports locking directly to the system tray.

📱 Built-In TOTP 2FA Authenticator

• Live 2FA Codes: Displays real-time TOTP codes and countdown timers in the bottom inspector bar, Quick View dialog, and an always-on-top pop-out authenticator window (Ctrl+Shift+T).
• Offline QR Code Scanner & Generator:
	• Screen Capture Overlay: Drag-select any QR code on your screen to decode otpauth:// secrets offline using a built-in C# QR decoder.
	• Drag-and-Drop QR Decoding: Drag QR image files, browser images, or base64 data URIs directly onto the entry dialog.
	• Offline QR Generation: Render scannable otpauth:// QR codes 100% in memory to sync entries with mobile authenticator apps.

🗂️ Vault Organization & Smart Views

• Nested Group Hierarchy: Organize credentials into folders and subfolders with drag-and-drop reordering, Ctrl+Drag nesting, and Alt+Up/Down keyboard sorting.
• Favorites & Smart Filters:
	• ★ Favorite: Star entries to pin them to the top of every view.
	• 🔍 Smart Filters: Built-in audit views for 2FA Enabled, Weak / Reused Passwords, Old Passwords (configurable expiry threshold), and Unassigned entries.
• Recycle Bin & Auto-Purge: Soft-deletes entries to a Trash folder with configurable automatic retention cleanup.
• Rich Entry Data: Supports UPN (User Principal Name) fields, password version history with one-click restore, unlimited custom key-value fields, and encrypted file attachments (up to 100 KB each) with in-app image and text preview.

🎲 Password Generator & Maintenance

• Cryptographically Secure Generator: Uses System.Security.Cryptography.RandomNumberGenerator for both high-entropy random passwords (customizable length and character sets) and wordlist-based passphrases (Easy mode).
• Bulk Generator (Ctrl+G): Generate 1–100 passwords at once with live bit-entropy strength meters and one-click saving to a new entry.
• Import / Export & Encrypted Backups: Supports password-protected JSON backups (.bak), KeePass 2.x XML import, and CSV import/export (Chrome, Bitwarden, KeePass).
• Vault Tuneup & Health Report: Repairs orphaned records or circular group loops, restores missing certificate files, vacuums/compacts storage, and exports a full vault health report.

Requirements & Usage

• OS: Windows 10 / 11 with PowerShell 5.1+ (.NET Framework)
• Execution Mode: Must be launched in Single-Threaded Apartment (-STA) mode:powershell
powershell.exe -STA -ExecutionPolicy Bypass -File .\keepass.ps1
Use code with caution.
• Optional Flags: Pass -ShowWindow to keep the host PowerShell console visible on startup (hidden automatically by default).


Key Shortcuts


Shortcut	Action
Ctrl + N / Ctrl + E	New Entry / Edit Entry
Space or F3	Quick View (Read-only preview, live 2FA, attachments)
Ctrl + C / Ctrl + B / Ctrl + Shift + B	Copy Password / Username / UPN
Ctrl + T / Ctrl + Shift + T	Copy 2FA Code / Open Pop-Out Live 2FA Window
Ctrl + U / Ctrl + Shift + U	Copy URL / Open URL in Browser
Ctrl + P / Ctrl + D	Toggle Favorite / Duplicate Entry
Ctrl + G	Open Bulk Password Generator
Ctrl + L / Ctrl + M	Lock Vault / Minimize to System Tray & Lock
Ctrl + F / Esc	Focus Search / Clear Search Filter
F1	Open Built-in User Guide & Full Shortcut Reference
