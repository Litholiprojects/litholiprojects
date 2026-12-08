CREATE TABLE IF NOT EXISTS users (id BIGSERIAL PRIMARY KEY, full_name TEXT NOT NULL, email TEXT NOT NULL UNIQUE, phone TEXT, password_hash TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'student' CHECK (role IN ('student','facilitator','assessor','administrator','finance','employer')), is_active BOOLEAN NOT NULL DEFAULT TRUE, email_verified_at TIMESTAMPTZ, created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW());
CREATE TABLE IF NOT EXISTS student_profiles (user_id BIGINT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE, student_number TEXT UNIQUE, id_number TEXT, date_of_birth DATE, gender TEXT, address TEXT, province TEXT, highest_qualification TEXT, emergency_contact TEXT, profile_complete BOOLEAN NOT NULL DEFAULT FALSE);
CREATE TABLE IF NOT EXISTS course_categories (id BIGSERIAL PRIMARY KEY, name TEXT NOT NULL UNIQUE, description TEXT);
CREATE TABLE IF NOT EXISTS courses (id BIGSERIAL PRIMARY KEY, code TEXT NOT NULL UNIQUE, title TEXT NOT NULL, category_id BIGINT REFERENCES course_categories(id) ON DELETE SET NULL, description TEXT NOT NULL, outcomes TEXT[] NOT NULL DEFAULT '{}', entry_requirements TEXT, duration TEXT, delivery_modes TEXT[] NOT NULL DEFAULT ARRAY['Contact','Practical'], indicative_fee NUMERIC(12,2), fee_currency TEXT NOT NULL DEFAULT 'ZAR', accreditation_status TEXT NOT NULL DEFAULT 'Not yet confirmed', accrediting_body TEXT, is_published BOOLEAN NOT NULL DEFAULT TRUE, created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW());
CREATE TABLE IF NOT EXISTS admissions_applications (id BIGSERIAL PRIMARY KEY, reference TEXT NOT NULL UNIQUE, applicant_name TEXT NOT NULL, email TEXT NOT NULL, phone TEXT NOT NULL, course_id BIGINT REFERENCES courses(id) ON DELETE SET NULL, education_level TEXT, province TEXT DEFAULT 'Eastern Cape', message TEXT, status TEXT NOT NULL DEFAULT 'received' CHECK(status IN ('received','under_review','shortlisted','accepted','waitlisted','declined','enrolled')), reviewer_notes TEXT, reviewed_by BIGINT REFERENCES users(id), created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW());
CREATE TABLE IF NOT EXISTS bursary_providers (id BIGSERIAL PRIMARY KEY, name TEXT NOT NULL UNIQUE, website TEXT, contact_email TEXT, contact_phone TEXT);
CREATE TABLE IF NOT EXISTS bursaries (id BIGSERIAL PRIMARY KEY, provider_id BIGINT REFERENCES bursary_providers(id) ON DELETE SET NULL, title TEXT NOT NULL, description TEXT NOT NULL, eligibility TEXT[] NOT NULL DEFAULT '{}', supported_fields TEXT[] NOT NULL DEFAULT '{}', coverage TEXT[] NOT NULL DEFAULT '{}', funding_value TEXT, study_level TEXT[] NOT NULL DEFAULT '{}', province TEXT[] NOT NULL DEFAULT '{}', opens_at DATE, closes_at DATE, external_url TEXT, application_instructions TEXT, status TEXT NOT NULL DEFAULT 'draft' CHECK(status IN ('draft','open','closed','awarded')), verified_at TIMESTAMPTZ, verified_by BIGINT REFERENCES users(id), created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW());
CREATE TABLE IF NOT EXISTS bursary_applications (id BIGSERIAL PRIMARY KEY, reference TEXT NOT NULL UNIQUE, bursary_id BIGINT NOT NULL REFERENCES bursaries(id) ON DELETE CASCADE, student_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE, motivation TEXT, household_income_band TEXT, status TEXT NOT NULL DEFAULT 'submitted' CHECK(status IN ('submitted','screening','shortlisted','approved','declined','waitlisted')), reviewer_notes TEXT, created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), UNIQUE(bursary_id,student_id));
CREATE TABLE IF NOT EXISTS enrolments (id BIGSERIAL PRIMARY KEY, student_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE, course_id BIGINT NOT NULL REFERENCES courses(id), admission_application_id BIGINT REFERENCES admissions_applications(id), cohort TEXT, start_date DATE, expected_end_date DATE, status TEXT NOT NULL DEFAULT 'active' CHECK(status IN ('active','completed','withdrawn','deferred')), created_at TIMESTAMPTZ NOT NULL DEFAULT NOW());
CREATE TABLE IF NOT EXISTS learning_modules (id BIGSERIAL PRIMARY KEY, course_id BIGINT NOT NULL REFERENCES courses(id) ON DELETE CASCADE, title TEXT NOT NULL, description TEXT, sequence_no INTEGER NOT NULL DEFAULT 1, learning_material_url TEXT, created_at TIMESTAMPTZ NOT NULL DEFAULT NOW());
CREATE TABLE IF NOT EXISTS module_progress (id BIGSERIAL PRIMARY KEY, student_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE, module_id BIGINT NOT NULL REFERENCES learning_modules(id) ON DELETE CASCADE, status TEXT NOT NULL DEFAULT 'not_started' CHECK(status IN ('not_started','in_progress','completed')), completed_at TIMESTAMPTZ, UNIQUE(student_id,module_id));
CREATE TABLE IF NOT EXISTS attendance_sessions (id BIGSERIAL PRIMARY KEY, course_id BIGINT NOT NULL REFERENCES courses(id), cohort TEXT, session_date DATE NOT NULL, topic TEXT, facilitator_id BIGINT REFERENCES users(id), created_at TIMESTAMPTZ NOT NULL DEFAULT NOW());
CREATE TABLE IF NOT EXISTS attendance_records (id BIGSERIAL PRIMARY KEY, session_id BIGINT NOT NULL REFERENCES attendance_sessions(id) ON DELETE CASCADE, student_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE, status TEXT NOT NULL CHECK(status IN ('present','absent','late','excused')), notes TEXT, recorded_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), UNIQUE(session_id,student_id));
CREATE TABLE IF NOT EXISTS assessments (id BIGSERIAL PRIMARY KEY, course_id BIGINT NOT NULL REFERENCES courses(id) ON DELETE CASCADE, title TEXT NOT NULL, description TEXT, due_date DATE, assessor_id BIGINT REFERENCES users(id), max_mark NUMERIC(7,2) NOT NULL DEFAULT 100, created_at TIMESTAMPTZ NOT NULL DEFAULT NOW());
CREATE TABLE IF NOT EXISTS assessment_results (id BIGSERIAL PRIMARY KEY, assessment_id BIGINT NOT NULL REFERENCES assessments(id) ON DELETE CASCADE, student_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE, mark NUMERIC(7,2), feedback TEXT, status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','submitted','marked','moderated')), marked_by BIGINT REFERENCES users(id), updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), UNIQUE(assessment_id,student_id));
CREATE TABLE IF NOT EXISTS certificates (id BIGSERIAL PRIMARY KEY, certificate_number TEXT NOT NULL UNIQUE, verification_code TEXT NOT NULL UNIQUE, student_id BIGINT NOT NULL REFERENCES users(id), course_id BIGINT NOT NULL REFERENCES courses(id), issue_date DATE NOT NULL DEFAULT CURRENT_DATE, expiry_date DATE, result TEXT, status TEXT NOT NULL DEFAULT 'issued' CHECK(status IN ('issued','revoked','expired')), created_at TIMESTAMPTZ NOT NULL DEFAULT NOW());
CREATE TABLE IF NOT EXISTS invoices (id BIGSERIAL PRIMARY KEY, invoice_number TEXT NOT NULL UNIQUE, student_id BIGINT NOT NULL REFERENCES users(id), description TEXT NOT NULL, amount NUMERIC(12,2) NOT NULL, currency TEXT NOT NULL DEFAULT 'ZAR', due_date DATE, status TEXT NOT NULL DEFAULT 'issued' CHECK(status IN ('draft','issued','part_paid','paid','overdue','cancelled')), created_at TIMESTAMPTZ NOT NULL DEFAULT NOW());
CREATE TABLE IF NOT EXISTS payments (id BIGSERIAL PRIMARY KEY, invoice_id BIGINT NOT NULL REFERENCES invoices(id), amount NUMERIC(12,2) NOT NULL, method TEXT, provider_reference TEXT, status TEXT NOT NULL DEFAULT 'recorded' CHECK(status IN ('pending','recorded','failed','refunded')), received_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), recorded_by BIGINT REFERENCES users(id));
CREATE TABLE IF NOT EXISTS employer_profiles (user_id BIGINT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE, organisation TEXT NOT NULL, industry TEXT, website TEXT, contact_person TEXT);
CREATE TABLE IF NOT EXISTS job_opportunities (id BIGSERIAL PRIMARY KEY, employer_id BIGINT REFERENCES users(id), title TEXT NOT NULL, organisation TEXT NOT NULL, location TEXT, description TEXT NOT NULL, requirements TEXT, closing_date DATE, external_url TEXT, status TEXT NOT NULL DEFAULT 'draft' CHECK(status IN ('draft','published','closed')), created_at TIMESTAMPTZ NOT NULL DEFAULT NOW());
CREATE TABLE IF NOT EXISTS job_applications (id BIGSERIAL PRIMARY KEY, job_id BIGINT NOT NULL REFERENCES job_opportunities(id) ON DELETE CASCADE, student_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE, cover_note TEXT, status TEXT NOT NULL DEFAULT 'submitted', created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), UNIQUE(job_id,student_id));
CREATE TABLE IF NOT EXISTS announcements (id BIGSERIAL PRIMARY KEY, title TEXT NOT NULL, body TEXT NOT NULL, audience TEXT NOT NULL DEFAULT 'all', published BOOLEAN NOT NULL DEFAULT FALSE, created_by BIGINT REFERENCES users(id), created_at TIMESTAMPTZ NOT NULL DEFAULT NOW());
CREATE TABLE IF NOT EXISTS audit_logs (id BIGSERIAL PRIMARY KEY, actor_id BIGINT REFERENCES users(id), action TEXT NOT NULL, entity_type TEXT, entity_id TEXT, metadata JSONB NOT NULL DEFAULT '{}', created_at TIMESTAMPTZ NOT NULL DEFAULT NOW());
CREATE INDEX IF NOT EXISTS idx_admissions_status ON admissions_applications(status);
CREATE INDEX IF NOT EXISTS idx_bursaries_status ON bursaries(status,closes_at);
CREATE INDEX IF NOT EXISTS idx_bursary_apps_student ON bursary_applications(student_id);
CREATE INDEX IF NOT EXISTS idx_enrolments_student ON enrolments(student_id);
CREATE INDEX IF NOT EXISTS idx_attendance_student ON attendance_records(student_id);
CREATE INDEX IF NOT EXISTS idx_certificates_verification ON certificates(verification_code);

-- Learner application enrichment and POPIA consent tracking.
ALTER TABLE student_profiles ADD COLUMN IF NOT EXISTS municipality TEXT;
ALTER TABLE student_profiles ADD COLUMN IF NOT EXISTS nationality TEXT;
ALTER TABLE student_profiles ADD COLUMN IF NOT EXISTS employment_status TEXT;
ALTER TABLE student_profiles ADD COLUMN IF NOT EXISTS emergency_contact_name TEXT;
ALTER TABLE student_profiles ADD COLUMN IF NOT EXISTS emergency_contact_phone TEXT;
ALTER TABLE student_profiles ADD COLUMN IF NOT EXISTS previous_training TEXT;
ALTER TABLE student_profiles ADD COLUMN IF NOT EXISTS support_needs TEXT;
ALTER TABLE student_profiles ADD COLUMN IF NOT EXISTS privacy_consent_at TIMESTAMPTZ;

ALTER TABLE admissions_applications ADD COLUMN IF NOT EXISTS student_id BIGINT REFERENCES users(id) ON DELETE SET NULL;
ALTER TABLE admissions_applications ADD COLUMN IF NOT EXISTS date_of_birth DATE;
ALTER TABLE admissions_applications ADD COLUMN IF NOT EXISTS id_number TEXT;
ALTER TABLE admissions_applications ADD COLUMN IF NOT EXISTS gender TEXT;
ALTER TABLE admissions_applications ADD COLUMN IF NOT EXISTS address TEXT;
ALTER TABLE admissions_applications ADD COLUMN IF NOT EXISTS municipality TEXT;
ALTER TABLE admissions_applications ADD COLUMN IF NOT EXISTS employment_status TEXT;
ALTER TABLE admissions_applications ADD COLUMN IF NOT EXISTS emergency_contact_name TEXT;
ALTER TABLE admissions_applications ADD COLUMN IF NOT EXISTS emergency_contact_phone TEXT;
ALTER TABLE admissions_applications ADD COLUMN IF NOT EXISTS previous_training TEXT;
ALTER TABLE admissions_applications ADD COLUMN IF NOT EXISTS funding_required BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE admissions_applications ADD COLUMN IF NOT EXISTS funding_notes TEXT;
ALTER TABLE admissions_applications ADD COLUMN IF NOT EXISTS privacy_consent_at TIMESTAMPTZ;
ALTER TABLE admissions_applications ADD COLUMN IF NOT EXISTS consent_version TEXT;

CREATE INDEX IF NOT EXISTS idx_admissions_student ON admissions_applications(student_id);
CREATE INDEX IF NOT EXISTS idx_admissions_email ON admissions_applications(email);


-- Mandatory R250 invoice per new programme application.
ALTER TABLE invoices ALTER COLUMN student_id DROP NOT NULL;
ALTER TABLE invoices ADD COLUMN IF NOT EXISTS admission_application_id BIGINT REFERENCES admissions_applications(id) ON DELETE SET NULL;
CREATE UNIQUE INDEX IF NOT EXISTS idx_invoices_admission_application ON invoices(admission_application_id) WHERE admission_application_id IS NOT NULL;

ALTER TABLE admissions_applications DROP CONSTRAINT IF EXISTS admissions_applications_status_check;
ALTER TABLE admissions_applications ADD CONSTRAINT admissions_applications_status_check
  CHECK (status IN ('awaiting_application_fee','received','under_review','shortlisted','accepted','waitlisted','declined','enrolled'));


-- Public adult and rural-enterprise assistance applications.
CREATE TABLE IF NOT EXISTS business_support_applications (
  id BIGSERIAL PRIMARY KEY,
  reference TEXT NOT NULL UNIQUE,
  full_name TEXT NOT NULL,
  email TEXT NOT NULL,
  phone TEXT NOT NULL,
  business_name TEXT,
  industry TEXT NOT NULL,
  business_stage TEXT NOT NULL,
  support_needs JSONB NOT NULL DEFAULT '[]'::jsonb,
  details JSONB NOT NULL DEFAULT '{}'::jsonb,
  status TEXT NOT NULL DEFAULT 'new' CHECK (status IN ('new','contacted','consultation_booked','in_development','awaiting_external_decision','approved','established','closed')),
  reviewer_notes TEXT,
  reviewed_by BIGINT REFERENCES users(id),
  privacy_consent_at TIMESTAMPTZ NOT NULL,
  consent_version TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_business_support_created ON business_support_applications(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_business_support_status ON business_support_applications(status);
CREATE INDEX IF NOT EXISTS idx_business_support_industry ON business_support_applications(industry);


-- Private CV files attached to admissions records. Files are stored in PostgreSQL,
-- not the web service filesystem, so deploys do not discard submitted documents.
CREATE TABLE IF NOT EXISTS application_documents (
  id BIGSERIAL PRIMARY KEY,
  admission_application_id BIGINT NOT NULL REFERENCES admissions_applications(id) ON DELETE CASCADE,
  document_type TEXT NOT NULL DEFAULT 'cv' CHECK (document_type = 'cv'),
  original_filename TEXT NOT NULL,
  mime_type TEXT NOT NULL CHECK (mime_type IN (
    'application/pdf',
    'application/msword',
    'application/vnd.openxmlformats-officedocument.wordprocessingml.document'
  )),
  file_size INTEGER NOT NULL CHECK (file_size BETWEEN 1 AND 8388608),
  sha256 CHAR(64) NOT NULL,
  file_data BYTEA NOT NULL,
  uploaded_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  UNIQUE (admission_application_id, document_type)
);
CREATE INDEX IF NOT EXISTS idx_application_documents_admission
  ON application_documents(admission_application_id);


-- Supporting files attached to business-support enquiries. Files remain private
-- in PostgreSQL and can be retrieved only through authenticated staff routes.
CREATE TABLE IF NOT EXISTS business_support_documents (
  id BIGSERIAL PRIMARY KEY,
  application_id BIGINT NOT NULL REFERENCES business_support_applications(id) ON DELETE CASCADE,
  original_filename TEXT NOT NULL,
  mime_type TEXT NOT NULL CHECK (mime_type IN (
    'application/pdf',
    'application/msword',
    'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
    'image/jpeg',
    'image/png'
  )),
  file_size INTEGER NOT NULL CHECK (file_size BETWEEN 1 AND 8388608),
  sha256 CHAR(64) NOT NULL,
  file_data BYTEA NOT NULL,
  uploaded_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_business_support_documents_application
  ON business_support_documents(application_id);


-- Makwande Careers job application assistance intake, temporarily hosted by Litholi.
CREATE TABLE IF NOT EXISTS career_support_requests (
  id BIGSERIAL PRIMARY KEY,
  reference TEXT NOT NULL UNIQUE,
  full_name TEXT NOT NULL,
  email TEXT NOT NULL,
  phone TEXT NOT NULL,
  location TEXT NOT NULL,
  qualification TEXT,
  field_of_study TEXT,
  experience_level TEXT NOT NULL,
  target_roles TEXT NOT NULL,
  preferred_sectors TEXT,
  preferred_locations TEXT,
  services JSONB NOT NULL DEFAULT '[]'::jsonb,
  additional_notes TEXT,
  status TEXT NOT NULL DEFAULT 'new'
    CHECK (status IN ('new','contacted','consultation_scheduled','awaiting_documents','cv_review','active_support','paused','placed','closed')),
  reviewer_notes TEXT,
  reviewed_by BIGINT REFERENCES users(id),
  privacy_consent_at TIMESTAMPTZ NOT NULL,
  consent_version TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_career_support_created ON career_support_requests(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_career_support_status ON career_support_requests(status);
CREATE INDEX IF NOT EXISTS idx_career_support_email ON career_support_requests(email);

-- Optional CV files are stored privately and linked to the assistance request.
CREATE TABLE IF NOT EXISTS career_support_documents (
  id BIGSERIAL PRIMARY KEY,
  request_id BIGINT NOT NULL REFERENCES career_support_requests(id) ON DELETE CASCADE,
  original_filename TEXT NOT NULL,
  mime_type TEXT NOT NULL CHECK (mime_type IN (
    'application/pdf',
    'application/msword',
    'application/vnd.openxmlformats-officedocument.wordprocessingml.document'
  )),
  file_size INTEGER NOT NULL CHECK (file_size BETWEEN 1 AND 8388608),
  sha256 CHAR(64) NOT NULL,
  file_data BYTEA NOT NULL,
  uploaded_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  UNIQUE (request_id)
);
CREATE INDEX IF NOT EXISTS idx_career_support_documents_request ON career_support_documents(request_id);
