# HTTP Monitor Dashboard

Frontend dashboard for the **Internet Engineering — Fall 2026 (تمرین داشبورد پایش HTTP)** course homework, built strictly with **vanilla HTML, CSS, and JavaScript** using the browser **Fetch API** against the shared OpenAPI 3.0.3 contract (`http-monitor.yaml`).

No frontend frameworks (React, Vue, Bootstrap) or charting libraries are used in the UI. Charts in the Daily Statistics view are implemented with pure CSS.

## Project Structure

- `index.html` — Semantic HTML5 markup for authentication, dashboard views, and modals.
- `src/styles.css` — Pure CSS3 stylesheet (design tokens, responsive layout, tables, modals, and pure CSS bar charts).
- `src/js/config.js` — Configurable API base URL storage and validation.
- `src/js/validation.js` — Client-side validation matching every constraint in `http-monitor.yaml`.
- `src/js/api.js` — Fetch API client implementing all 7 OpenAPI endpoints with in-memory `Authorization: Bearer <token>` handling and automatic logout on `401`.
- `src/js/app.js` — DOM rendering (using `textContent` / `createElement` only), navigation, search/filter, statistics, alerts, and modals.
- `http-monitor.yaml` — Shared OpenAPI 3.0.3 API specification.
- `server.ts` — Optional Express preview mock server mounted at `/api/mock` implementing the exact `http-monitor.yaml` contract so the app works immediately out of the box.

## Running with Prism Mock Server (Homework Grading Setup)

1. Install **Node.js 24.18 or newer** (older versions fail with `ERR_REQUIRE_ESM`).
2. Start the Prism mock server in the directory containing `http-monitor.yaml`:

   ```bash
   npx @stoplight/prism-cli mock http-monitor.yaml
   ```

   Prism listens at `http://localhost:4010` by default.

3. Serve the frontend with any local static web server (no build step required):

   ```bash
   npx serve .
   # or
   python3 -m http.server 5500
   ```

4. Open the dashboard in your browser and select **Prism :4010** (`http://localhost:4010`) in the **API Server Base URL** panel (available on both the Sign In screen and the **Server Config** page inside the dashboard).

## Running with the Built-in Preview Mock Server

```bash
npm install
npm run dev
```

This serves the vanilla frontend and mounts a stateful OpenAPI-compliant mock API at `/api/mock`.

Sample account seeded on startup (from the OpenAPI contract example):

- **Username:** `demo_user`
- **Password:** `example-password`

You can also register a brand-new account via **Register** (`POST /users`), which starts with an empty endpoint list (`[]`) so both populated and empty states can be verified.

## Switching to the Go Backend (Homework 4)

Without changing any frontend code, open the **API Server Base URL** selector (either before sign in or under **Server Config**) and choose **Go Backend :8080** (`http://localhost:8080`) or enter any custom `http://` / `https://` base URL.

Switching servers clears the current in-memory Bearer token and returns to the Sign In screen.

## OpenAPI Contract Coverage

| Feature | Method & Path | Notes |
| --- | --- | --- |
| User Registration | `POST /users` | Validates `username` (`3–32`, `[a-zA-Z0-9_]`) and `password` (`8–64`); handles `201`, `400`, `409`, `415`, `500`. |
| User Login | `POST /login` | Stores opaque Bearer token in JS memory only; clears token on logout or any `401`. |
| List URLs | `GET /urls` | Displays URL, status (`up`, `down`, `pending`), interval, threshold, last status code, last checked UTC timestamp (`Not checked yet` if `null`), and consecutive failures. |
| Add URL | `POST /urls` | Validates `http(s)://` URL (max 2048 chars), integer interval (`30–300`), threshold (`0–100`); handles `409 url_limit_reached` (max 20 URLs). |
| Update Settings | `PATCH /urls/{id}` | Updates `interval_seconds` and/or `failure_threshold` only; URL address is read-only. |
| Daily Statistics | `GET /urls/{id}/statistics?date=YYYY-MM-DD` | Queries UTC day totals; renders pure CSS stacked & vertical bar comparison plus zero-data state. |
| Alerts | `GET /urls/{id}/alerts` | Displays alert ID, UTC timestamp, recorded failure count, and active threshold, plus empty state. |

## AI Tool Usage Disclosure

AI assistance was used while scaffolding this project for:
- Generating the initial pure HTML/CSS/JS dashboard layout (`index.html`, `src/styles.css`, `src/js/*`).
- Writing the OpenAPI-compliant Express mock server (`server.ts`) for local/preview testing.
- Drafting this `README.md`.

Make sure you review and understand every module before submitting or presenting your homework.
