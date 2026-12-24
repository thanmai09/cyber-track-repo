# Red Planet Shop: Mars Shot X Cyber Challenge

Red Planet Shop is a small online shop built for this challenge. It has security weaknesses, and your job is to find them, prove them, fix them and explain them clearly.

Everything in this app is made up. The products, users, orders and addresses are fake.

## Your task

1. **Find** as many security weaknesses as you can.
2. **Prove** each one: show how to reproduce it, with evidence such as screenshots or request and response text.
3. **Fix** the ones you can, in the code, and show the fix working.
4. **Explain** each finding in a report that a non-technical shop owner could understand.

You do not need to find everything. A few findings that are well proven, well fixed and clearly explained score better than a long list of guesses.

## Run the shop on your own computer

You need Docker Desktop (or Docker Engine) installed.

```
docker compose up --build
```

Then open http://localhost:5000 in your browser.

The shop is only reachable from your own computer, so other teams and the college network cannot see it.

To start again with fresh data, stop it with Ctrl+C and run the same command again. The data resets every time the shop starts.

## Accounts you can use

| Username | Password |
|---|---|
| alice | alice-pass-1 |
| bob | bob-pass-1 |

These are two ordinary customers. Use both when you test, so you can check whether one customer can reach the other's information.

## Rules of engagement

1. **Test only this shop**, running on your own computer. Never test the college network, other teams' computers, Mars Shot X systems or any other website.
2. **Fake data only.** Never use or collect real personal information.
3. **Report honestly.** Show real evidence for what you claim. Findings you cannot reproduce will not count.
4. **AI tools are allowed.** You must still be able to explain and reproduce every finding yourself, and you must say in your report how you used AI.
5. **Keep it confidential.** Share your findings only with your team and the Mars Shot X team.

Breaking these rules ends your entry.

## What to submit

Upload three files to your team folder by the deadline we give you:

1. **Demo video** (maximum 3 minutes): show one attack working, then show your fix stopping it.
2. **Findings report**: for each weakness, say what it is, how serious it is and why, how to reproduce it, your evidence, how you fixed it (or would fix it), and what risk remains. Add the tools and methods you used, how you used AI tools and what you checked yourself, and a link to your GitHub repository with your fixes.
3. **Team CVs**: one for each team member.

## Tips

- Your browser's developer tools show every request the shop makes.
- Free tools such as Burp Suite Community Edition and curl are fine to use on the shop.
- Make small commits to your GitHub repository as you fix things. The history shows your work.
