# SK STUDIO — Single-Place Free Hosting with Permanent Admin Updates

## Single-Place Free Setup (GitHub + Render Only — No External DB Needed!)
1. **Upload this folder** to a **Private GitHub Repository** (e.g., `yourname/skstudio-cms`).
2. **Create a Free Web Service on Render**:
   - **Language**: `Node`
   - **Build Command**: `npm install`
   - **Start Command**: `npm start`
3. **Make Admin Edits Permanent by Default**:
   Add these Environment Variables on Render:
   - `NODE_ENV` = `production`
   - `SESSION_SECRET` = `<any-long-random-secret>`
   - `GITHUB_TOKEN` = `<your-github-personal-access-token>` (with `Contents: Read & Write` permission)
   - `GITHUB_REPO` = `yourname/skstudio-cms`
   When you click **Save as Default** in `/admin`, the server automatically commits the updated `data/site-config.json` to your GitHub repo so it becomes the permanent default!
4. **Live URLs**:
   - Public Website: `https://your-app.onrender.com/`
   - Private 2-Step Admin Login: `https://your-app.onrender.com/admin-login`
