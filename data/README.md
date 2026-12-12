# data/

`common_passwords.txt` - the 10,000 most common passwords, one per line.

- Source: SecLists, `Passwords/Common-Credentials/10k-most-common.txt`
  (https://github.com/danielmiessler/SecLists), MIT licence, Daniel Miessler et al.
- Used by `app/security/password_policy.py` to reject common passwords
  (ASVS v5.0.0-6.2.4 asks for at least the top 3,000).
- The file is read as data only. It is never executed.
