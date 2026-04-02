# Secure Password Manager

A command-line password manager with AES-256 encryption.

## Features

- **Secure encryption**: AES-256 with PBKDF2 for key derivation
- **Master Password**: A single password to access all others
- **Password Generator**: Cryptographically secure generation
- **Strength Check**: Password reliability analysis
- **Categories**: Organize passwords by category
- **Search**: Quick search by name, username, or category
- **CLI interface**: Easy to use

## Requirements

- Python 3.7+
- `cryptography` library (only external dependency)

```bash
pip install cryptography
```

## 🚀 Usage

### Running the program

```bash
python password_manager.py
```

### First run

On first run, the program will ask you to create a master password:
- Minimum 8 characters
- Remember it—without it, you won’t be able to access your passwords!

### Commands

1. **Add Password** - Create a new entry
2. **View All Passwords** - Show all saved passwords
3. **Find Password** - Search by name/username/category
4. **Delete Password** - Delete an entry
5. **Generate Password** - Create a secure password
6. **Categories** - View categories
7. **Check Password Strength** - Analyze password strength


Translated with DeepL.com (free version)
## 🔧 Technical Details

### Architecture

```
password_manager.py
├── Crypto              # Encryption/decryption
│   ├── derive_key()    # PBKDF2 key derivation
│   ├── encrypt()       # AES-256-CBC encryption
│   └── decrypt()       # Decryption
├── PasswordGenerator   # Password generation
│   ├── generate()      # Create passwords
│   └── check_strength()# Strength check
├── PasswordEntry       # Entry model
├── PasswordManager     # Manager logic
│   ├── initialize_vault()
│   ├── unlock()
│   ├── save()
│   ├── add_entry()
│   ├── search()
│   └── delete_entry()
└── CLI                 # User interface
```

### Encryption

- **Algorithm**: AES-256 in CBC mode
- **Key derivation**: PBKDF2-HMAC-SHA256 (100,000 iterations)
- **Padding**: PKCS7
- **Random components**: 
  - Salt (16 bytes) for each storage
  - IV (16 bytes) for each encryption

### Storage file structure

```json
{
  "salt": "base64_encoded_salt",
  "iv": "base64_encoded_iv",
  "data": "base64_encoded_encrypted_data"
}
```

The encrypted data contains:
```json
{
  "version": "1.0",
  "entries": [
    {
      "title": "Gmail",
      "username": "user@gmail.com",
      "password": "secret123",
      "url": "https://gmail.com",
      "notes": "Personal email",
      "category": "email",
      "created_at": "2024-01-01T12:00:00",
      "modified_at": "2024-01-01T12:00:00"
    }
  ]
}
```

## Security

### ✅ Advantages

- Passwords are never stored in plain text
- Uses a cryptographically secure generator (`secrets`)
- Strong key derivation (PBKDF2, 100k iterations)
- Standard encryption (AES-256)

### ⚠️ Limitations

- The master password cannot be recovered (if forgotten, access is lost)
- The vault file is stored locally
- No two-factor authentication
- No synchronization between devices

### 🔒 Recommendations

1. **Master password**:
   - Minimum 12 characters
   - Combination of letters, numbers, and symbols
   - Unique (not used anywhere else)

2. **Backup**:
   ```bash
   cp ~/.password_vault.enc ~/.password_vault.backup
   ```

3. **File protection** (Linux/macOS):
   ```bash
   chmod 600 ~/.password_vault.enc
   ```

## 📖 Usage examples
### Adding a Password

```
Name: GitHub
Username: myusername
Generate password automatically? (y/n): y
Password length: 20
Generated password: X9#mK2$pL@4nR8vQ1wZ!
URL: https://github.com
Notes: Personal account
Category: development
```

### Search

```
Search: github
--- 1 result found ---
📌 GitHub
   Username: myusername
   Category: development
```

### Password generation

```
Length: 24
Use symbols? (y/n): y
Generated password: K9#mX2$pL@4nR8vQ1wZ!eF3G
Strength: Very strong
```

### Possible Extensions:

- [ ] Export/Import (CSV, JSON)
- [ ] Password Change History
- [ ] Automatic Password Leak Check (Have I Been Pwned API)
- [ ] Password Expiration
- [ ] Biometric Authentication
- [ ] GUI version (Tkinter)
- [ ] Synchronization via Git