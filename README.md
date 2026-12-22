# 🔐 KeyNest Pro
### Your Digital Life. One Secure Nest.

KeyNest Pro is a privacy-focused, offline digital vault designed to securely organize and manage your online accounts, email credentials, mobile apps, personal information, and important documents — all in one place.

Built using **HTML, CSS, and Vanilla JavaScript**, KeyNest Pro uses modern browser cryptography to protect locally stored vault data without requiring a backend server or cloud account.

---

## ✨ Features

### 🔑 1. Account Management
- Store website and application login credentials.
- Manage usernames, emails, phone numbers, and passwords.
- Save recovery emails, security questions, and additional details.
- Organize accounts by category.
- Mark favorite accounts and pin frequently used items.
- Copy credentials with one click.

### 📧 2. Email Management
- Maintain multiple email accounts.
- Store email addresses and passwords.
- Categorize emails by purpose.
- Save recovery information and custom details.

### 📱 3. Mobile App Management
- Maintain a personal inventory of mobile applications.
- Store usernames, linked emails, and passwords.
- Organize applications alphabetically.
- Track application-related information.

### 🪪 4. Personal Information Vault
- Store important personal and professional information.
- Organize identity, banking, educational, and other details.
- Add custom fields and headings.
- Keep frequently accessed information easily available.

### 📁 5. Secure Document Storage
- Upload and organize important documents.
- Supports PDF, JPEG, JPG, AVIF, Word, PPT, Excel, images, and text files.
- Capture documents using the device camera where supported.
- Preview supported documents.
- Monitor available, used, and remaining storage.
- Categorize documents for easier management.
- Encrypt documents before storing them locally.

### 🛡️ 6. Advanced Security
- AES-256-GCM encryption.
- PBKDF2-SHA256 key derivation with 310,000 iterations.
- Master password protection.
- Optional biometric authentication.
- Automatic vault locking.
- Clipboard auto-clear.
- Panic lock using keyboard shortcuts or phone shake.
- Decoy vault with a separate password.
- Failed unlock attempt tracking.
- Password reuse detection.
- Password age reminders.
- Security report.

### 🔍 7. Password Tools
- Password strength checker.
- Password generator.
- Customizable password length.
- Uppercase, lowercase, numbers, and special characters.
- Easy-to-read password generation.
- Passphrase generation.

### 🎨 8. Personalization
Choose from five visual themes:
- White
- Blush
- Matcha
- Sky
- Midnight

Switch themes whenever you want.

### 📌 9. Smart Organization
- Smart search across stored information.
- Category-based filtering.
- Custom-field search.
- Date-based filtering.
- Alphabetical sorting.
- Most-used and recently added sorting.
- Pin up to six frequently used items.

### 📋 10. Activity Tracking
- Track vault access and locking events.
- Record added, edited, and deleted items.
- Track copy and download activities.
- Detect supported screenshot shortcuts.
- Review timestamped activity history.
- Export activity logs in PDF, Word, CSV, or TXT.

### ⬇️ 11. Backup & Data Export
- Export encrypted vault backups.
- Restore data from a backup.
- Download complete application data.
- Export selected information or individual items.
- Supported export formats include PDF, DOCX, HTML, TXT, CSV, and encrypted JSON backups.
- Master password confirmation before downloads.

---

## 🧰 Tech Stack

| Technology | Purpose |
|---|---|
| HTML5 | Application structure |
| CSS3 | Styling, layouts, and themes |
| JavaScript (Vanilla) | Application functionality |
| Web Crypto API | Encryption and cryptographic operations |
| IndexedDB | Encrypted document storage |
| LocalStorage | Encrypted vault and preferences |
| WebAuthn | Optional device biometric authentication |
| Android WebView Bridge | Optional Android integration |

---

## 🔐 Security Architecture

KeyNest Pro follows a local-first security approach.

**Encryption workflow:**

1. The user creates a master password.
2. PBKDF2-SHA256 derives an encryption key using a randomly generated salt.
3. AES-256-GCM encrypts the vault data.
4. The encrypted vault is stored locally.
5. Documents are encrypted individually and stored in IndexedDB.

**Important security notes:**
- Your vault is not synchronized with a cloud server.
- The master password is not recoverable.
- Keep regular encrypted backups.
- Exported PDF and Word documents are not encrypted.
- Browser-based screenshot detection has platform limitations.
- Biometric functionality depends on browser support, HTTPS/localhost, or the Android integration.

---

## 🚀 Getting Started

### Prerequisites
- A modern web browser.
- No backend server or database installation required.

### Installation

**1. Clone the repository**

```bash
git clone https://github.com/Akshara-CodeX/KeyNest-Pro.git
```

**2. Navigate to the project folder**

```bash
cd KeyNest-Pro
```

**3. Open the application**

Open `index.html` in your browser.

Alternatively, use the VS Code Live Server extension.

**4. Create your vault**

- Enter your name (optional).
- Create a strong master password.
- Confirm your password.
- Unlock your personal vault.

Your KeyNest Pro workspace is ready!

---

## 📂 Project Structure

```text
KeyNest-Pro/
│
├── index.html
├── styles.css
├── app.js
└── README.md
```

| File | Description |
|---|---|
| `index.html` | Application layout and interface |
| `styles.css` | Styling, responsive layouts, and themes |
| `app.js` | Vault functionality, encryption, storage, and interactions |
| `README.md` | Project documentation |

---

## ⚠️ Important Notice

KeyNest Pro is designed as a local-first personal vault.

- Your data is stored in the browser's local storage and IndexedDB.
- Clearing browser data or losing the device can result in permanent data loss.
- Always maintain encrypted backups.
- Never share your master password or exported unencrypted documents.
- Avoid using this project as the sole storage location for critical credentials without independent backups and security review.

---

## 🎯 Project Objective

The objective of KeyNest Pro is to provide a single, convenient, privacy-focused workspace where users can organize their digital identities, credentials, personal information, and important documents.

Instead of managing information across multiple applications and scattered files, KeyNest Pro brings everything together inside one locally stored encrypted vault.

---

## 👩‍💻 Author - AKSHARA

**Developed as a personal frontend development project.**

### KeyNest Pro — One Vault. Countless Possibilities. 🔐