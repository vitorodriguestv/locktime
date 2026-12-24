# LockTime

Find a time that works for everyone. No accounts for invitees, free to run.

- Frontend: `public/index.html` (no build step)
- API: `functions/api/[[path]].js` (Cloudflare Pages Functions + D1)
- Email: Brevo (secret `BREVO_API_KEY`); sender is the first active Brevo sender
- Events and answers are deleted 30 days after creation; the organiser can delete an event earlier, with the button on its page

Local test: `npm i` then `npx wrangler pages dev public --d1=DB`

MIT licence.
