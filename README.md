# Câlune

Application web en français pour deux : suivi du cycle, humeurs, petits mots et un compagnon à élever ensemble.

- `public/` : l'application, installable sur l'écran d'accueil
- `src/worker.js` : le petit serveur Cloudflare (synchronisation chiffrée, notifications)

Les nouvelles partagées sont chiffrées sur le téléphone. Le serveur ne reçoit jamais la clé.
Les dates du cycle sont des estimations : elles ne servent ni de contraception ni d'avis médical.

Mise en ligne : `npm install`, puis `npm run deploy`.
