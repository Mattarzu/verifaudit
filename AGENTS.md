# verifaudit

- Use trusted synthetic tasks only. Keep verifier evaluation offline and isolated. Check both known-wrong and independently correct candidates. A passing reference alone is insufficient.
- Review `README.md` and the sandbox preflight in `.github/workflows/tests.yml` before running `python3 -m pytest -q -ra`. Report isolation failures separately. Never weaken the verifier or disable isolation to turn a failure into a pass.
