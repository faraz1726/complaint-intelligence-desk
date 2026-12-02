# Complaint Intelligence Desk

Prototype for the Delhi Police Internship Programme 2026-27 (Technology & Project Implementation Division).

Paste a cyber-fraud complaint and the tool extracts phone numbers, UPI IDs, websites, accounts, amounts, dates, names and Delhi localities; classifies the complaint; scores priority; writes a summary with suggested next steps; and links it to earlier complaints sharing the same identifiers.

- Pure HTML, CSS and JavaScript. No build step, no database, no server, no external libraries. Works offline.
- Register is stored in the browser (localStorage). "Reset demo data" restores the 15 synthetic complaints.
- All data is synthetic. Outputs are suggestions for officer review.

## Run the Deployed Project online
open https://complaint-intelligence-desk.netlify.app/
 
## Run locally
Open `index.html` in a browser.


## Phase 2 ideas
Hindi support, PostgreSQL storage with officer login and audit log, ML/NLP classifier, NCRP integration, role-based access.
