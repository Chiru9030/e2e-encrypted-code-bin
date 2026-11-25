# End-to-End Encrypted Code Bin

A zero-knowledge, secure pastebin clone built with Node.js and Express.

## 📖 Complete Brief
This project is designed to allow developers to share snippets of sensitive code, logs, or credentials securely over the internet without trusting the host server. The core security feature is its "Zero-Knowledge Architecture." All encryption and decryption happen client-side (in the browser). The server only ever receives and stores the AES ciphertext and the Initialization Vector (IV). The encryption key is included only in the URL fragment (e.g., `#key`), which browsers explicitly do not send to the server. Consequently, even if the database is breached, the stored data remains unreadable.

## ✨ Features
- **Client-Side Encryption:** Payloads are encrypted in the browser before ever touching the network.
- **Zero-Knowledge Backend:** The server only routes and stores ciphertexts; it lacks the keys to read the data.
- **URL-Based Key Distribution:** AES keys are dynamically generated and appended as URL fragments, ensuring that the secret never hits the backend API.
- **Lightweight Design:** Powered by Express.js with a small memory footprint.

## 🛠 Prerequisites
- Node.js (v14+ recommended)
- npm or yarn

## 🚀 How to Run

1. **Navigate to the application directory:**
   ```bash
   cd ./e2e-encrypted-code-bin/
   ```

2. **Install dependencies:**
   ```bash
   npm install
   ```

3. **Start the server:**
   ```bash
   node server.js
   ```

4. **Expected Output:**
   The server will bind to port 3000 (usually `http://localhost:3000`) and await incoming encrypted payloads:
   ```text
   [+] E2E Encrypted Code Bin SaaS running on port 3000
   [!] Zero-Knowledge Architecture Active: The server cannot read the pastes.
   ```
   *(Note: You'll typically interact with this via its REST API or a front-end client placed in the `public` directory, if implemented).*
