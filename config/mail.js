// Transactional mail settings (demo - NEVER do this)
const SMTP_HOST = "smtp.internal.meridian.example";
// Before committing, replace the "..." on the next line with a strong
// DUMMY password of your own choosing (12+ characters). Never use a
// real credential - the whole point is that gitleaks catches it:
const SMTP_PASSWORD = "DemoNotReal9!kq";

export function mailConfig() {
  return { host: SMTP_HOST, password: SMTP_PASSWORD };
}