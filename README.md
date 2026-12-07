# Litholi Global Spark Centre — Backend

Institutional API and PostgreSQL data model for Litholi Global Spark Centre (Pty) Ltd.

## Included capabilities

- Student registration, login, profile records and role-based access.
- 40 seeded programme outlines across nine industry and professional divisions.
- Public programme catalogue and online admissions with application references.
- Bursary and scholarship opportunity records, applications, eligibility and review workflows.
- Student dashboard, enrolments and learning progress.
- Administrator, facilitator, assessor, finance, employer and student roles.
- Attendance sessions and digital registers.
- Assessments, marks and feedback.
- Certificate issue and public verification endpoint.
- Invoices and administrative payment records.
- Employer vacancies and candidate application workflows.
- Announcements, audit logs and institutional overview reporting.

## Runtime and environment

Node.js 20+ and PostgreSQL.

| Variable | Purpose |
|---|---|
| DATABASE_URL | PostgreSQL connection string |
| JWT_SECRET | Random JWT signing secret; never commit it |
| CORS_ORIGIN | Comma-separated allowed frontend origins |
| ADMIN_EMAIL | Initial administrator email |
| ADMIN_PASSWORD | Initial administrator password; set privately in Render |
| PUBLIC_APP_URL | Public frontend URL |

## Deployment

The root render.yaml defines the API and its PostgreSQL database. Render deploys from the main branch after the initial Blueprint sync is approved.

Build: npm install  
Start: npm run db:seed && npm start  
Health check: /api/health

The frontend is deployed separately from the Litholi-Global-Spark-Centre repository as a Render Static Site. Configure VITE_API_URL with the backend origin.

## Initial administrator

Set ADMIN_EMAIL and ADMIN_PASSWORD in the Render service Environment page before first deployment. The seed script creates the administrator only when that email does not already exist. Never put credentials in source control or public messages.

## Governance and production readiness

Course descriptions are programme outlines, not claims of accreditation. Accreditation status is recorded as “Not yet confirmed” until documentary evidence and relevant approvals have been verified. Publish bursaries only after confirming the provider, funding terms, eligibility, official application route and deadline. The bursary catalogue starts empty so the site does not advertise invented funding.

Payment records in this release are manual administrative records; no payment processor is connected. Certificate records and verification API are implemented, while branded downloadable PDF generation and QR image rendering are a subsequent release. Secure learner document storage, email/SMS delivery, password reset and integration testing are also production launch items. Use HTTPS and a managed paid database for learner records.

## API groups

- /api/auth — registration, login and session identity
- /api/courses — public programme catalogue
- /api/admissions — public application submission
- /api/bursaries — opportunities and student applications
- /api/student — learner dashboard, profile and learning progress
- /api/employer — employer vacancies and application review
- /api/admin — institutional management, assessments, attendance, finance and certificates
- /api/certificates/verify/:code — public certificate validation
- /api/jobs — published employment opportunities
