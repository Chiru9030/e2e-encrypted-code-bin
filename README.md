# End-to-End Encrypted Code Bin (SaaS Mode)

A "Zero-Knowledge" pastebin. 

## The Problem
Standard code bins (like Pastebin or GitHub Gists) store your data in plaintext on their servers. If their database is breached or subpoenaed, your data is exposed.

## The Solution
This web app performs **AES-256-GCM encryption natively in your web browser** using the Web Crypto API before the data ever leaves your computer.
The symmetric decryption key is appended to the URL fragment (`#id_key`).
Because fragments are strictly handled by the browser and are **never sent to the server in HTTP requests**, the backend Node.js server literally only stores useless, encrypted ciphertext.

## Usage
```bash
npm install
npm start
```
Go to `http://localhost:3000` in your browser.
