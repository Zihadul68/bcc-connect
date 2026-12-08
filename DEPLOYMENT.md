# Deploying BCC Connect Publicly (Option 2)

BCC Connect requires **HTTPS** in production so the browser Web Crypto API (`crypto.subtle`) works for all users. Platforms like **Render** and **Railway** provide free/automatic HTTPS out of the box.

## 1. Push Your Code to GitHub
From `c:\Users\User\Documents\bcc-connect`:
```bat
git init
git add .
git commit -m "BCC Connect Stage 2"
```
Verify `.env`, `node_modules/`, and `uploads/` are NOT staged (`.gitignore` excludes them). Push to a private or public GitHub repository.

## 2. Create a Managed PostgreSQL Database (e.g., on Render or Railway)
1. Create a new **PostgreSQL** database in your cloud dashboard.
2. Copy its **External / Internal Database URL** (`DATABASE_URL`).

## 3. Deploy the Node.js Web Service
1. Create a new **Web Service** connected to your GitHub repo.
2. **Build Command:** `npm install`
3. **Start Command:** `npm start`
4. **Health Check Path:** `/api/health`
5. **Persistent Disk (Recommended):** Mount a persistent disk (e.g. `/var/data/uploads`) so uploaded `.enc` files survive redeploys, and set `UPLOAD_DIR=/var/data/uploads`.
6. **Environment Variables:**
   - `NODE_ENV=production`
   - `DATABASE_URL=<your-hosted-postgres-url>`
   - `JWT_SECRET=<generate-a-long-64-char-random-string>`
   - `UPLOAD_DIR=/var/data/uploads` (if using a persistent disk)

## 4. Initialize Database Tables
Open the service's **Shell** in your cloud dashboard (or run locally once with the external `DATABASE_URL`) and run:
```bash
npm run db:setup
```

Your app will now be live on an `https://` URL accessible from any browser.
