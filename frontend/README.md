# AutoShield frontend

The web interface: Next.js, TypeScript and plain CSS.

```bash
npm install
npm run dev     # http://localhost:3000
npm test
npm run lint
npm run build
```

In development, requests to `/api` go to `http://localhost:8000`. Set `BACKEND_URL` to use another server. In production nginx does this, so build no address into the app.

- `app/` has one folder for each page. The colours are at the top of `globals.css`.
- `components/` has what the pages share. `Gel.tsx` draws the striped fingerprint of a file from its hash, so the same file always looks the same.
- `lib/api.ts` is the only place that talks to the server.
- `../packages/shared/types` describes what the server sends.

The server sends made-up records until there are real ones, and always for Wazuh alerts. The pages say so when that happens.
