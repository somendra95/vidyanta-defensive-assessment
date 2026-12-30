# Vidyanta Notice Board · Defensive assessment

Start with [the report](Vidyanta_Assessment.pdf), [scope](Vidyanta_Task_05_Scope.pdf) and [tracker](Assessment_Tracker.xlsx). The EdVyro kit calls this Task 4. The roadmap calls it Task 5.

Somendra supplied the scope, session design, output handling, dependency priorities and logging requirements. Implementation, test execution and report preparation were carried out in an isolated coding workspace on his behalf. This is a defensive replacement for the fictional exercise. No external target, personal device or real account was tested.

## Evidence

* [Original functional run](baseline.txt) and [integrated run](smoke.txt) use the ten EdVyro assertions. The harness fixes the loopback port to 4871, closes connections between calls and supplies the same local Origin. A stale connection and then three origin rejections during harness setup were resolved before the matched runs. The adapter exports the replacement createApp to the original runner.
* [Baseline contract excerpt](before-controls.txt) and [final results](after.txt) cover eight expectations. F03 was green throughout. F07 and F08 were added retrospectively and compared with the intact starter. The control suite counts its parent as one Node test.
* [Commit index](commits.txt) and [Git history](history.bundle) retain the actual local commits. Run `git clone history.bundle review` then `git -C review log --oneline`. Components are wired together in 1c5f956. The smoke result applies to that integrated build. Starter files and seed credentials are excluded.
* To repeat the baseline in an authorized private copy, put controls.test.cjs in the starter root and add a root app.js containing `module.exports=require('./src/app');`. Run `node --test --test-reporter=spec controls.test.cjs` with port 4871 free. Keep the original fixtures private.

## Local use

Use Node 24 and the locked dependencies. In a prepared offline cache run `npm ci --offline --ignore-scripts --no-audit --no-fund`, then `npm test`. This run used the existing installed tree after an offline cache miss. All 68 installed package versions matched the lock. A registry audit remains outside scope.

For a local demo set LAB_PASSWORD privately to a fresh synthetic value of 16–256 characters. Run `npm start`, open http://127.0.0.1:4871/login and use sample@example.invalid. Stop with Ctrl+C and clear the variable. No user records persist. Files are short synthetic fixtures, Markdown is plain text, and the demo exposes one student. Staff roles use the supplied test harness. Never expose this HTTP exercise to a network.

## References

[EdVyro kit](https://edvyro.in/datasets/task-kits/cyber-security-task-4.html) · [Node releases](https://nodejs.org/en/about/previous-releases) · [npm audit](https://docs.npmjs.com/cli/v11/commands/npm-audit/) · [OWASP session guidance](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html)
