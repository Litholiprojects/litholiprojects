require('dotenv').config();
const express = require('express');
const cors = require('cors');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcryptjs');
const crypto = require('crypto');
const { Pool } = require('pg');
const multer = require('multer');
const { z } = require('zod');

if (!process.env.DATABASE_URL || !process.env.JWT_SECRET) {
  console.error('DATABASE_URL and JWT_SECRET must be configured.');
  process.exit(1);
}
const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.DB_SSL === 'true' ? { rejectUnauthorized: false } : undefined,
  max: 10,
  idleTimeoutMillis: 30000,
  connectionTimeoutMillis: 10000
});
const app = express();
const PORT = process.env.PORT || 10000;
app.set('trust proxy', 1);
app.use(helmet());
const allowedOrigins = (process.env.CORS_ORIGIN || '').split(',').map(value => value.trim()).filter(Boolean);
app.use(cors({ origin: (origin, callback) => { if (!origin || !allowedOrigins.length || allowedOrigins.includes(origin)) return callback(null, true); return callback(new Error('Origin is not allowed by CORS.')); }, credentials: true }));
app.use(express.json({ limit: '1mb' }));
const cvMultipartParser = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 8 * 1024 * 1024, files: 1, fields: 80, fieldSize: 30000 }
});
const uploadCv = (req, res, next) => cvMultipartParser.single('cv')(req, res, error => {
  if (!error) return next();
  if (error instanceof multer.MulterError && error.code === 'LIMIT_FILE_SIZE') {
    return res.status(413).json({ error: 'Your CV must be 8 MB or smaller.' });
  }
  return res.status(400).json({ error: 'Upload one CV only. Accepted formats are PDF, DOC or DOCX.' });
});

const businessDocsParser = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 8 * 1024 * 1024, files: 8, fields: 120, fieldSize: 30000 }
});
const uploadBusinessDocuments = (req, res, next) => businessDocsParser.array('business_documents', 8)(req, res, error => {
  if (error) {
    if (error instanceof multer.MulterError && error.code === 'LIMIT_FILE_SIZE') {
      return res.status(413).json({ error: 'Each supporting document must be 8 MB or smaller.' });
    }
    return res.status(400).json({ error: 'Upload no more than 8 supporting files.' });
  }
  // Multipart parsers represent a single repeated form field as a string;
  // normalise checkbox fields so the API always receives arrays.
  for (const key of ['support_needs','documents_available']) {
    if (req.body[key] == null) req.body[key] = [];
    else if (!Array.isArray(req.body[key])) req.body[key] = [req.body[key]];
  }
  next();
});
app.use('/api/auth', rateLimit({ windowMs: 15 * 60 * 1000, limit: 30, standardHeaders: true, legacyHeaders: false }));
app.use('/api/admissions', rateLimit({ windowMs: 60 * 60 * 1000, limit: 12, standardHeaders: true, legacyHeaders: false }));
app.use('/api/business-support', rateLimit({ windowMs: 60 * 60 * 1000, limit: 8, standardHeaders: true, legacyHeaders: false }));
app.use('/api/career-support', rateLimit({ windowMs: 60 * 60 * 1000, limit: 12, standardHeaders: true, legacyHeaders: false }));
const BUSINESS_INDUSTRIES = ["Agriculture, forestry and fishing","Mining and quarrying","Manufacturing and processing","Electricity, gas, utilities and renewable energy","Water, sanitation and waste services","Construction and built environment","Wholesale and retail trade","Transport, logistics and storage","Accommodation, tourism and travel","Food services, catering and hospitality","Information technology, software and telecommunications","Finance, insurance and fintech","Real estate and property services","Professional, scientific and technical services","Administrative and business support services","Education, training and childcare","Healthcare, medical and social care","Arts, culture, media and entertainment","Creative industries, fashion and textiles","Beauty, personal care and wellness","Automotive, machinery and equipment repairs","Security and safety services","Security, guarding and private security services","Cleaning, facilities and property maintenance","Environmental services and recycling","Community services, NGOs and cooperatives","E-commerce and online businesses","Other / mixed industry"];
const BUSINESS_SUPPORT_STATUSES = ['new','contacted','consultation_booked','in_development','awaiting_external_decision','approved','established','closed'];

const wrap = fn => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);
const ref = prefix => prefix + '-' + new Date().toISOString().slice(0, 10).replace(/-/g, '') + '-' + crypto.randomBytes(3).toString('hex').toUpperCase();
const APPLICATION_FEE = 250;
const emailClean = value => String(value || '').trim().toLowerCase();
const formBoolean = value => value === true || value === 'true' || value === 'on';
const optionalBoolean = z.preprocess(formBoolean, z.boolean());
const requiredConsent = z.preprocess(formBoolean, z.literal(true));

const validateCvUpload = file => {
  if (!file) return null;
  const rawName = String(file.originalname || 'CV');
  const baseName = rawName.split(/[\\/]/).pop() || 'CV';
  const extension = (baseName.toLowerCase().match(/\.([a-z0-9]+)$/) || [])[1];
  const buffer = file.buffer;
  let mimeType = null;
  if (extension === 'pdf' && buffer.subarray(0, 5).toString('ascii') === '%PDF-') {
    mimeType = 'application/pdf';
  } else if (extension === 'docx' && buffer.length >= 4 && buffer[0] === 0x50 && buffer[1] === 0x4b) {
    mimeType = 'application/vnd.openxmlformats-officedocument.wordprocessingml.document';
  } else if (extension === 'doc' && buffer.subarray(0, 8).equals(Buffer.from([0xD0,0xCF,0x11,0xE0,0xA1,0xB1,0x1A,0xE1]))) {
    mimeType = 'application/msword';
  }
  if (!mimeType) return false;
  const originalFilename = baseName.replace(/[\r\n"]/g, '_').replace(/[^\p{L}\p{N}._ -]/gu, '_').slice(0, 180) || ('CV.' + extension);
  return { originalFilename, mimeType, buffer };
};
const saveApplicationCv = async (client, applicationId, cv) => {
  if (!cv) return false;
  const sha256 = crypto.createHash('sha256').update(cv.buffer).digest('hex');
  await client.query(
    'INSERT INTO application_documents(admission_application_id,document_type,original_filename,mime_type,file_size,sha256,file_data) VALUES($1,$2,$3,$4,$5,$6,$7)',
    [applicationId, 'cv', cv.originalFilename, cv.mimeType, cv.buffer.length, sha256, cv.buffer]
  );
  return true;
};

const validateBusinessDocument = file => {
  const rawName = String(file.originalname || 'supporting-document');
  const baseName = rawName.split('/').pop().split(String.fromCharCode(92)).pop() || 'supporting-document';
  const extension = baseName.toLowerCase().split('.').pop();
  const buffer = file.buffer;
  let mimeType = null;
  if (extension === 'pdf' && buffer.subarray(0, 5).toString('ascii') === '%PDF-') mimeType = 'application/pdf';
  else if (extension === 'docx' && buffer.length >= 4 && buffer[0] === 0x50 && buffer[1] === 0x4b) mimeType = 'application/vnd.openxmlformats-officedocument.wordprocessingml.document';
  else if (extension === 'doc' && buffer.subarray(0, 8).equals(Buffer.from([0xD0,0xCF,0x11,0xE0,0xA1,0xB1,0x1A,0xE1]))) mimeType = 'application/msword';
  else if (extension === 'png' && buffer.subarray(0, 8).equals(Buffer.from([0x89,0x50,0x4E,0x47,0x0D,0x0A,0x1A,0x0A]))) mimeType = 'image/png';
  else if (['jpg','jpeg'].includes(extension) && buffer[0] === 0xFF && buffer[1] === 0xD8 && buffer[2] === 0xFF) mimeType = 'image/jpeg';
  if (!mimeType) return false;
  const originalFilename = baseName.replaceAll(String.fromCharCode(13), '_').replaceAll(String.fromCharCode(10), '_').replaceAll('"', '_').slice(0, 180) || ('document.' + extension);
  return { originalFilename, mimeType, buffer };
};
const saveBusinessDocuments = async (client, applicationId, documents) => {
  for (const document of documents) {
    const sha256 = crypto.createHash('sha256').update(document.buffer).digest('hex');
    await client.query(
      'INSERT INTO business_support_documents(application_id,original_filename,mime_type,file_size,sha256,file_data) VALUES($1,$2,$3,$4,$5,$6)',
      [applicationId, document.originalFilename, document.mimeType, document.buffer.length, sha256, document.buffer]
    );
  }
};
const roles = (...allowed) => (req, res, next) => {
  if (!req.user || !allowed.includes(req.user.role)) return res.status(403).json({ error: 'You do not have permission to perform this action.' });
  next();
};
const auth = wrap(async (req, res, next) => {
  const header = req.headers.authorization || '';
  if (!header.startsWith('Bearer ')) return res.status(401).json({ error: 'Sign in to continue.' });
  try {
    const payload = jwt.verify(header.slice(7), process.env.JWT_SECRET);
    const result = await pool.query('SELECT id,full_name,email,phone,role,is_active FROM users WHERE id=$1', [payload.sub]);
    if (!result.rowCount || !result.rows[0].is_active) return res.status(401).json({ error: 'Your account is inactive.' });
    req.user = result.rows[0];
    next();
  } catch (error) { return res.status(401).json({ error: 'Your session is invalid or has expired.' }); }
});
const audit = (actor, action, entity, id, metadata) => pool.query(
  'INSERT INTO audit_logs(actor_id,action,entity_type,entity_id,metadata) VALUES($1,$2,$3,$4,$5)',
  [actor, action, entity, String(id || ''), JSON.stringify(metadata || {})]
);

app.get('/api/health', wrap(async (req, res) => {
  await pool.query('SELECT 1');
  res.json({ status: 'ok', service: 'Litholi Global Spark Centre API', timestamp: new Date().toISOString() });
}));
app.get('/api/meta', wrap(async (req, res) => {
  const q = await pool.query('SELECT COUNT(*)::int count FROM courses WHERE is_published=TRUE');
  res.json({ institution: 'Litholi Global Spark Centre (Pty) Ltd', established: 2022, location: 'Kwa Sandile, Tozane, Engcobo, Eastern Cape, South Africa', publishedCourses: q.rows[0].count, version: '1.0.0' });
}));

app.post('/api/auth/register', uploadCv, wrap(async (req, res) => {
  const parsed = z.object({
    full_name: z.string().min(2).max(120), email: z.string().email(),
    password: z.string().min(12).max(128), phone: z.string().min(7).max(30),
    date_of_birth: z.string().regex(/^\d{4}-\d{2}-\d{2}$/).optional(),
    id_number: z.string().max(30).optional(), gender: z.string().max(40).optional(),
    nationality: z.string().max(80).optional(), address: z.string().min(5).max(300),
    municipality: z.string().min(2).max(100), province: z.string().min(2).max(100),
    highest_qualification: z.string().min(2).max(150), employment_status: z.string().max(80).optional(),
    emergency_contact_name: z.string().max(120).optional(), emergency_contact_phone: z.string().max(30).optional(),
    previous_training: z.string().max(1500).optional(), support_needs: z.string().max(1000).optional(),
    course_id: z.coerce.number().int().positive(), motivation: z.string().max(2000).optional(),
    funding_required: optionalBoolean, funding_notes: z.string().max(1000).optional(),
    application_fee_acknowledged: requiredConsent, privacy_consent: requiredConsent
  }).safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: 'Complete all required learner details, select a programme, acknowledge the compulsory R250 application fee and accept the privacy notice.', details: parsed.error.flatten() });
  const d = parsed.data;
  const cv = validateCvUpload(req.file);
  if (req.file && !cv) return res.status(400).json({ error: 'The CV must be a valid PDF, DOC or DOCX file.' });
  const course = await pool.query('SELECT id FROM courses WHERE id=$1 AND is_published=TRUE', [d.course_id]);
  if (!course.rowCount) return res.status(400).json({ error: 'The selected programme is not available.' });
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const hash = await bcrypt.hash(d.password, 12);
    const created = await client.query("INSERT INTO users(full_name,email,phone,password_hash,role) VALUES($1,$2,$3,$4,'student') RETURNING id,full_name,email,phone,role", [d.full_name, emailClean(d.email), d.phone, hash]);
    const studentNumber = ref('LGS');
    await client.query('INSERT INTO student_profiles(user_id,student_number,id_number,date_of_birth,gender,address,province,municipality,nationality,highest_qualification,employment_status,emergency_contact,emergency_contact_name,emergency_contact_phone,previous_training,support_needs,profile_complete,privacy_consent_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,TRUE,NOW())',
      [created.rows[0].id,studentNumber,d.id_number||null,d.date_of_birth||null,d.gender||null,d.address,d.province,d.municipality,d.nationality||'South African',d.highest_qualification,d.employment_status||null,d.emergency_contact_phone||null,d.emergency_contact_name||null,d.emergency_contact_phone||null,d.previous_training||null,d.support_needs||null]);
    const applicationReference = ref('ADM');
    const application = await client.query("INSERT INTO admissions_applications(reference,student_id,applicant_name,email,phone,course_id,education_level,province,message,date_of_birth,id_number,gender,address,municipality,employment_status,emergency_contact_name,emergency_contact_phone,previous_training,funding_required,funding_notes,privacy_consent_at,consent_version,status) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,NOW(),$21,'awaiting_application_fee') RETURNING id,reference,status,created_at",
      [applicationReference,created.rows[0].id,d.full_name,emailClean(d.email),d.phone,d.course_id,d.highest_qualification,d.province,d.motivation||null,d.date_of_birth||null,d.id_number||null,d.gender||null,d.address,d.municipality,d.employment_status||null,d.emergency_contact_name||null,d.emergency_contact_phone||null,d.previous_training||null,d.funding_required,d.funding_notes||null,'LGS-POPIA-2026-01']);
    await saveApplicationCv(client, application.rows[0].id, cv);
    const applicationFeeInvoice = await client.query('INSERT INTO invoices(invoice_number,student_id,admission_application_id,description,amount) VALUES($1,$2,$3,$4,$5) RETURNING invoice_number,description,amount,currency,status,created_at', [ref('INV'),created.rows[0].id,application.rows[0].id,'Compulsory application fee for '+applicationReference,APPLICATION_FEE]);
    await client.query('COMMIT');
    await audit(created.rows[0].id,'student.registered','student',created.rows[0].id,{application_reference:applicationReference,application_fee_invoice:applicationFeeInvoice.rows[0].invoice_number,application_fee_amount:APPLICATION_FEE});
    const token = jwt.sign({ sub: created.rows[0].id }, process.env.JWT_SECRET, { expiresIn: '12h' });
    res.status(201).json({ token, user: { ...created.rows[0], student_number: studentNumber }, application: application.rows[0], application_fee_invoice: applicationFeeInvoice.rows[0], cv_uploaded: Boolean(cv) });
  } catch (error) {
    await client.query('ROLLBACK');
    if (error.code === '23505') return res.status(409).json({ error: 'An account with this email already exists.' });
    throw error;
  } finally { client.release(); }
}));
app.post('/api/auth/login', wrap(async (req, res) => {
  const parsed = z.object({ email: z.string().email(), password: z.string().min(1) }).safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: 'Enter a valid email and password.' });
  const q = await pool.query('SELECT id,full_name,email,phone,role,password_hash,is_active FROM users WHERE email=$1', [emailClean(parsed.data.email)]);
  if (!q.rowCount || !q.rows[0].is_active || !(await bcrypt.compare(parsed.data.password, q.rows[0].password_hash))) return res.status(401).json({ error: 'Email or password is incorrect.' });
  const user = q.rows[0]; delete user.password_hash; delete user.is_active;
  res.json({ token: jwt.sign({ sub: user.id }, process.env.JWT_SECRET, { expiresIn: '12h' }), user });
}));
app.get('/api/auth/bootstrap-status', wrap(async (req, res) => {
  const admins = await pool.query("SELECT COUNT(*)::int count FROM users WHERE role='administrator' AND is_active=TRUE");
  res.json({ enabled: admins.rows[0].count === 0 && Boolean(process.env.ADMIN_BOOTSTRAP_TOKEN) });
}));
app.post('/api/auth/bootstrap-admin', wrap(async (req, res) => {
  if (!process.env.ADMIN_BOOTSTRAP_TOKEN) return res.status(503).json({ error: 'Administrator setup is not configured.' });
  const parsed = z.object({
    full_name: z.string().min(2).max(120),
    email: z.string().email(),
    password: z.string().min(12).max(128),
    bootstrap_token: z.string().min(20).max(256)
  }).safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: 'Enter a name, valid email, password of at least 12 characters and the setup token.' });
  const supplied = Buffer.from(parsed.data.bootstrap_token);
  const expected = Buffer.from(process.env.ADMIN_BOOTSTRAP_TOKEN);
  if (supplied.length !== expected.length || !crypto.timingSafeEqual(supplied, expected)) {
    return res.status(403).json({ error: 'The administrator setup token is incorrect.' });
  }
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    await client.query('SELECT pg_advisory_xact_lock($1)', [81720451]);
    const admins = await client.query("SELECT COUNT(*)::int count FROM users WHERE role='administrator' AND is_active=TRUE");
    if (admins.rows[0].count > 0) {
      await client.query('ROLLBACK');
      return res.status(409).json({ error: 'The initial administrator has already been created.' });
    }
    const passwordHash = await bcrypt.hash(parsed.data.password, 12);
    const created = await client.query(
      "INSERT INTO users(full_name,email,password_hash,role) VALUES($1,$2,$3,'administrator') RETURNING id,full_name,email,phone,role",
      [parsed.data.full_name, emailClean(parsed.data.email), passwordHash]
    );
    await client.query('INSERT INTO student_profiles(user_id) VALUES($1) ON CONFLICT DO NOTHING', [created.rows[0].id]);
    await client.query('COMMIT');
    await audit(created.rows[0].id, 'administrator.initialised', 'user', created.rows[0].id);
    const token = jwt.sign({ sub: created.rows[0].id }, process.env.JWT_SECRET, { expiresIn: '12h' });
    res.status(201).json({ token, user: created.rows[0] });
  } catch (error) {
    await client.query('ROLLBACK');
    if (error.code === '23505') return res.status(409).json({ error: 'An account with this email already exists.' });
    throw error;
  } finally {
    client.release();
  }
}));
app.get('/api/auth/me', auth, wrap(async (req, res) => {
  const p = await pool.query('SELECT * FROM student_profiles WHERE user_id=$1', [req.user.id]);
  res.json({ user: req.user, profile: p.rows[0] || null });
}));

app.get('/api/courses', wrap(async (req, res) => {
  const q = await pool.query(
    "SELECT c.*,cc.name category FROM courses c LEFT JOIN course_categories cc ON cc.id=c.category_id WHERE c.is_published=TRUE AND ($1::text IS NULL OR cc.name=$1) AND ($2::text IS NULL OR c.title ILIKE '%'||$2||'%' OR c.description ILIKE '%'||$2||'%') ORDER BY cc.name,c.title",
    [req.query.category || null, req.query.q || null]
  );
  res.json({ courses: q.rows });
}));
app.get('/api/courses/:id', wrap(async (req, res) => {
  const q = await pool.query('SELECT c.*,cc.name category FROM courses c LEFT JOIN course_categories cc ON cc.id=c.category_id WHERE c.id=$1 AND c.is_published=TRUE', [req.params.id]);
  if (!q.rowCount) return res.status(404).json({ error: 'Course not found.' });
  res.json({ course: q.rows[0] });
}));
app.post('/api/admissions/apply', uploadCv, wrap(async (req, res) => {
  const parsed = z.object({
    applicant_name:z.string().min(2).max(120), email:z.string().email(), phone:z.string().min(7).max(30),
    course_id:z.coerce.number().int().positive(), education_level:z.string().max(150).optional(),
    province:z.string().max(100).default('Eastern Cape'), address:z.string().max(300).optional(),
    municipality:z.string().max(100).optional(), date_of_birth:z.string().regex(/^\d{4}-\d{2}-\d{2}$/).optional(),
    id_number:z.string().max(30).optional(), employment_status:z.string().max(80).optional(),
    emergency_contact_name:z.string().max(120).optional(), emergency_contact_phone:z.string().max(30).optional(),
    previous_training:z.string().max(1500).optional(), message:z.string().max(2000).optional(),
    funding_required:optionalBoolean, funding_notes:z.string().max(1000).optional(),
    application_fee_acknowledged:requiredConsent, privacy_consent:requiredConsent
  }).safeParse(req.body);
  if(!parsed.success)return res.status(400).json({error:'Please complete the required details, select a programme, acknowledge the compulsory R250 application fee and accept the privacy notice.',details:parsed.error.flatten()});
  const d=parsed.data;
  const cv=validateCvUpload(req.file);
  if(req.file && !cv)return res.status(400).json({error:'The CV must be a valid PDF, DOC or DOCX file.'});
  const course=await pool.query('SELECT id FROM courses WHERE id=$1 AND is_published=TRUE',[d.course_id]);
  if(!course.rowCount)return res.status(400).json({error:'The selected programme is not available.'});
  const client=await pool.connect();
  try{
    await client.query('BEGIN');
    const application=await client.query("INSERT INTO admissions_applications(reference,applicant_name,email,phone,course_id,education_level,province,message,date_of_birth,id_number,address,municipality,employment_status,emergency_contact_name,emergency_contact_phone,previous_training,funding_required,funding_notes,privacy_consent_at,consent_version,status) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,NOW(),$19,'awaiting_application_fee') RETURNING id,reference,status,created_at",
      [ref('ADM'),d.applicant_name,emailClean(d.email),d.phone,d.course_id,d.education_level||null,d.province,d.message||null,d.date_of_birth||null,d.id_number||null,d.address||null,d.municipality||null,d.employment_status||null,d.emergency_contact_name||null,d.emergency_contact_phone||null,d.previous_training||null,d.funding_required,d.funding_notes||null,'LGS-POPIA-2026-01']);
    await saveApplicationCv(client, application.rows[0].id, cv);
    const invoice=await client.query('INSERT INTO invoices(invoice_number,student_id,admission_application_id,description,amount) VALUES($1,NULL,$2,$3,$4) RETURNING invoice_number,description,amount,currency,status,created_at',
      [ref('INV'),application.rows[0].id,'Compulsory application fee for '+application.rows[0].reference,APPLICATION_FEE]);
    await client.query('COMMIT');
    await audit(null,'admission.submitted','admission',application.rows[0].id,{application_reference:application.rows[0].reference,application_fee_invoice:invoice.rows[0].invoice_number,application_fee_amount:APPLICATION_FEE});
    res.status(201).json({message:'Application created. A compulsory R250 application-fee invoice has been issued. The application will move to review once payment is recorded.',application:application.rows[0],application_fee_invoice:invoice.rows[0],cv_uploaded:Boolean(cv)});
  }catch(error){await client.query('ROLLBACK');throw error;}
  finally{client.release();}
}));


app.post('/api/business-support/apply', uploadBusinessDocuments, wrap(async (req, res) => {
  const parsed = z.object({
    full_name: z.string().min(2).max(120),
    email: z.string().email().max(254),
    phone: z.string().min(7).max(30),
    preferred_contact: z.enum(['WhatsApp','Phone call','Email']).default('WhatsApp'),
    business_name: z.string().max(160).optional(),
    business_stage: z.enum(['idea','planning','newly_registered','operating','growing','cooperative','informal_trading']),
    legal_structure: z.string().max(100).optional(),
    registration_status: z.enum(['not_registered','registered','registration_in_progress','not_sure']),
    registration_number: z.string().max(80).optional(),
    industry: z.string().min(2).max(120).refine(value => BUSINESS_INDUSTRIES.includes(value), 'Select a listed industry.'),
    sub_sector: z.string().max(160).optional(),
    business_description: z.string().min(20).max(3000),
    start_date: z.string().max(30).optional(),
    physical_address: z.string().max(300).optional(),
    village_town: z.string().min(2).max(120),
    municipality: z.string().min(2).max(120),
    district: z.string().max(120).optional(),
    province: z.string().min(2).max(100),
    postal_code: z.string().max(12).optional(),
    employees: z.string().max(50).optional(),
    customer_market: z.string().max(1500).optional(),
    website_social: z.string().max(300).optional(),
    support_needs: z.array(z.string().min(2).max(120)).min(1).max(40),
    other_support: z.string().max(2000).optional(),
    business_plan_status: z.enum(['not_started','drafting','ready_for_submission','submitted_waiting','approved','uploaded','declined','not_applicable']),
    funding_status: z.enum(['not_seeking','exploring','preparing','submitted','awaiting_decision','approved','declined','not_sure']),
    funding_provider: z.string().max(180).optional(),
    funding_amount: z.preprocess(value => value === '' || value == null ? undefined : value, z.coerce.number().nonnegative().max(100000000).optional()),
    funding_purpose: z.string().max(1500).optional(),
    documents_available: z.array(z.string().min(2).max(120)).max(30).default([]),
    preferred_timeline: z.string().max(80).optional(),
    available_budget: z.string().max(120).optional(),
    additional_notes: z.string().max(2500).optional(),
    privacy_consent: requiredConsent,
    approval_acknowledgement: requiredConsent,
    website_url: z.string().max(300).optional()
  }).safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: 'Please complete the required contact, business, industry, support-needs and consent fields.', details: parsed.error.flatten() });
  const d = parsed.data;
  if (d.website_url) return res.status(400).json({ error: 'The enquiry could not be accepted.' });
  const files = req.files || [];
  const docs = files.map(validateBusinessDocument);
  if (docs.some(document => !document)) return res.status(400).json({ error: 'Supporting files must be valid PDF, DOC, DOCX, JPG or PNG files.' });
  const totalBytes = docs.reduce((sum, document) => sum + document.buffer.length, 0);
  if (totalBytes > 25 * 1024 * 1024) return res.status(413).json({ error: 'Supporting documents must total 25 MB or less.' });
  const { privacy_consent, approval_acknowledgement, website_url, ...details } = d;
  const reference = ref('BIZ');
  const client = await pool.connect();
  let saved;
  try {
    await client.query('BEGIN');
    saved = await client.query(
      'INSERT INTO business_support_applications(reference,full_name,email,phone,business_name,industry,business_stage,support_needs,details,privacy_consent_at,consent_version) VALUES($1,$2,$3,$4,$5,$6,$7,$8::jsonb,$9::jsonb,NOW(),$10) RETURNING id,reference,status,created_at',
      [reference,d.full_name,emailClean(d.email),d.phone,d.business_name||null,d.industry,d.business_stage,JSON.stringify(d.support_needs),JSON.stringify(details),'LGS-POPIA-2026-01']
    );
    await saveBusinessDocuments(client, saved.rows[0].id, docs);
    await client.query('COMMIT');
  } catch (error) {
    await client.query('ROLLBACK');
    throw error;
  } finally {
    client.release();
  }
  await audit(null,'business_support.submitted','business_support_application',saved.rows[0].id,{reference,industry:d.industry,business_stage:d.business_stage,document_count:docs.length});
  res.status(201).json({ message:'Your business-support enquiry and supporting documents have been received. The Centre will review the information and contact you using your preferred contact method.', application:saved.rows[0], documents_uploaded:docs.length });
}));

app.post('/api/career-support/apply', uploadCv, wrap(async (req, res) => {
  const services = req.body.services == null ? [] : (Array.isArray(req.body.services) ? req.body.services : [req.body.services]);
  req.body.services = services;
  const parsed = z.object({
    full_name: z.string().min(2).max(120),
    email: z.string().email().max(254),
    phone: z.string().min(7).max(30),
    location: z.string().min(2).max(150),
    qualification: z.string().max(180).optional(),
    field_of_study: z.string().max(160).optional(),
    experience_level: z.string().min(2).max(100),
    target_roles: z.string().min(2).max(300),
    preferred_sectors: z.string().max(300).optional(),
    preferred_locations: z.string().max(200).optional(),
    services: z.array(z.string().min(2).max(100)).min(1).max(8),
    additional_notes: z.string().max(1800).optional(),
    privacy_consent: requiredConsent,
    website_url: z.string().max(300).optional()
  }).safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error:'Complete your contact details, career goals, requested service and privacy consent before submitting.' });
  const d = parsed.data;
  if (d.website_url) return res.status(400).json({ error:'The enquiry could not be accepted.' });
  const cv = validateCvUpload(req.file);
  if (cv === false) return res.status(400).json({ error:'Upload a valid PDF, DOC or DOCX CV.' });
  const { privacy_consent, website_url, ...details } = d;
  const reference = ref('MKW');
  const client = await pool.connect();
  let saved;
  try {
    await client.query('BEGIN');
    saved = await client.query(
      'INSERT INTO career_support_requests(reference,full_name,email,phone,location,qualification,field_of_study,experience_level,target_roles,preferred_sectors,preferred_locations,services,additional_notes,privacy_consent_at,consent_version) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12::jsonb,$13,NOW(),$14) RETURNING id,reference,status,created_at',
      [reference,d.full_name,emailClean(d.email),d.phone,d.location,d.qualification||null,d.field_of_study||null,d.experience_level,d.target_roles,d.preferred_sectors||null,d.preferred_locations||null,JSON.stringify(d.services),d.additional_notes||null,'LGS-POPIA-2026-02']
    );
    if (cv) {
      const sha256 = crypto.createHash('sha256').update(cv.buffer).digest('hex');
      await client.query(
        'INSERT INTO career_support_documents(request_id,original_filename,mime_type,file_size,sha256,file_data) VALUES($1,$2,$3,$4,$5,$6)',
        [saved.rows[0].id,cv.originalFilename,cv.mimeType,cv.buffer.length,sha256,cv.buffer]
      );
    }
    await client.query('COMMIT');
  } catch (error) {
    await client.query('ROLLBACK');
    throw error;
  } finally {
    client.release();
  }
  await audit(null,'career_support.submitted','career_support_request',saved.rows[0].id,{reference,services:d.services,cv_uploaded:Boolean(cv)});
  res.status(201).json({
    message:'Your Makwande Careers enquiry has been received. The team will review your requirements and contact you using the details supplied.',
    request:saved.rows[0],
    cv_uploaded:Boolean(cv)
  });
}));

app.get('/api/bursaries', wrap(async (req, res) => {
  const q = await pool.query("SELECT b.*,p.name provider_name,p.website provider_website,p.contact_email provider_email,p.contact_phone provider_phone FROM bursaries b LEFT JOIN bursary_providers p ON p.id=b.provider_id WHERE b.status='open' AND (b.closes_at IS NULL OR b.closes_at>=CURRENT_DATE) ORDER BY b.closes_at NULLS LAST,b.created_at DESC");
  res.json({ bursaries: q.rows });
}));
app.get('/api/bursaries/:id', wrap(async (req, res) => {
  const q = await pool.query("SELECT b.*,p.name provider_name,p.website provider_website,p.contact_email provider_email,p.contact_phone provider_phone FROM bursaries b LEFT JOIN bursary_providers p ON p.id=b.provider_id WHERE b.id=$1 AND b.status='open'", [req.params.id]);
  if (!q.rowCount) return res.status(404).json({ error: 'This bursary is not currently open.' });
  res.json({ bursary: q.rows[0] });
}));
app.post('/api/bursaries/:id/apply', auth, roles('student'), wrap(async (req, res) => {
  const b = await pool.query("SELECT id FROM bursaries WHERE id=$1 AND status='open' AND (closes_at IS NULL OR closes_at>=CURRENT_DATE)", [req.params.id]);
  if (!b.rowCount) return res.status(404).json({ error: 'This bursary is not accepting applications.' });
  const parsed = z.object({ motivation: z.string().min(50).max(4000), household_income_band: z.string().max(100).optional() }).safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: 'Provide a motivation of at least 50 characters.' });
  try {
    const q = await pool.query('INSERT INTO bursary_applications(reference,bursary_id,student_id,motivation,household_income_band) VALUES($1,$2,$3,$4,$5) RETURNING reference,status,created_at', [ref('BUR'), req.params.id, req.user.id, parsed.data.motivation, parsed.data.household_income_band || null]);
    res.status(201).json({ application: q.rows[0] });
  } catch (error) {
    if (error.code === '23505') return res.status(409).json({ error: 'You have already applied for this bursary.' });
    throw error;
  }
}));

app.get('/api/student/dashboard', auth, roles('student'), wrap(async (req, res) => {
  const id = req.user.id;
  const [profile, enrolments, admissions, bursaries, certificates, attendance, assessments, learning, invoices] = await Promise.all([
    pool.query('SELECT * FROM student_profiles WHERE user_id=$1', [id]),
    pool.query('SELECT e.*,c.title course_title,c.code FROM enrolments e JOIN courses c ON c.id=e.course_id WHERE e.student_id=$1 ORDER BY e.created_at DESC', [id]),
    pool.query('SELECT reference,status,created_at,course_id,education_level FROM admissions_applications WHERE student_id=$1 OR email=$2 ORDER BY created_at DESC', [id,req.user.email]),
    pool.query('SELECT ba.reference,ba.status,ba.created_at,b.title bursary_title FROM bursary_applications ba JOIN bursaries b ON b.id=ba.bursary_id WHERE ba.student_id=$1 ORDER BY ba.created_at DESC', [id]),
    pool.query('SELECT ce.certificate_number,ce.verification_code,ce.issue_date,ce.status,c.title course_title FROM certificates ce JOIN courses c ON c.id=ce.course_id WHERE ce.student_id=$1', [id]),
    pool.query('SELECT ar.status,COUNT(*)::int count FROM attendance_records ar WHERE ar.student_id=$1 GROUP BY ar.status', [id]),
    pool.query('SELECT a.title assessment_title,ar.mark,ar.status,a.max_mark FROM assessment_results ar JOIN assessments a ON a.id=ar.assessment_id WHERE ar.student_id=$1 ORDER BY ar.updated_at DESC', [id]),
    pool.query("SELECT COUNT(*)::int total,COUNT(*) FILTER(WHERE mp.status='completed')::int completed FROM module_progress mp WHERE mp.student_id=$1", [id]),
    pool.query("SELECT i.*,COALESCE((SELECT SUM(p.amount) FROM payments p WHERE p.invoice_id=i.id AND p.status='recorded'),0) paid FROM invoices i WHERE i.student_id=$1 ORDER BY i.created_at DESC", [id])
  ]);
  res.json({ profile: profile.rows[0] || null, enrolments: enrolments.rows, admissions: admissions.rows, bursaryApplications: bursaries.rows, certificates: certificates.rows, attendance: attendance.rows, assessments: assessments.rows, learning: learning.rows[0], invoices: invoices.rows });
}));
app.patch('/api/student/profile', auth, wrap(async (req, res) => {
  const parsed = z.object({
    phone:z.string().min(7).max(30).optional(), id_number:z.string().max(30).optional(),
    date_of_birth:z.string().regex(/^\d{4}-\d{2}-\d{2}$/).optional(), gender:z.string().max(40).optional(),
    nationality:z.string().max(80).optional(), address:z.string().max(300).optional(),
    municipality:z.string().max(100).optional(), province:z.string().max(100).optional(),
    highest_qualification:z.string().max(150).optional(), employment_status:z.string().max(80).optional(),
    emergency_contact_name:z.string().max(120).optional(), emergency_contact_phone:z.string().max(30).optional(),
    previous_training:z.string().max(1500).optional(), support_needs:z.string().max(1000).optional()
  }).safeParse(req.body);
  if(!parsed.success)return res.status(400).json({error:'Invalid profile details.',details:parsed.error.flatten()});
  const d=parsed.data;
  await pool.query('UPDATE users SET phone=COALESCE($2,phone),updated_at=NOW() WHERE id=$1',[req.user.id,d.phone||null]);
  await pool.query('INSERT INTO student_profiles(user_id,id_number,date_of_birth,gender,nationality,address,municipality,province,highest_qualification,employment_status,emergency_contact_name,emergency_contact_phone,previous_training,support_needs,profile_complete) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,TRUE) ON CONFLICT(user_id) DO UPDATE SET id_number=COALESCE(EXCLUDED.id_number,student_profiles.id_number),date_of_birth=COALESCE(EXCLUDED.date_of_birth,student_profiles.date_of_birth),gender=COALESCE(EXCLUDED.gender,student_profiles.gender),nationality=COALESCE(EXCLUDED.nationality,student_profiles.nationality),address=COALESCE(EXCLUDED.address,student_profiles.address),municipality=COALESCE(EXCLUDED.municipality,student_profiles.municipality),province=COALESCE(EXCLUDED.province,student_profiles.province),highest_qualification=COALESCE(EXCLUDED.highest_qualification,student_profiles.highest_qualification),employment_status=COALESCE(EXCLUDED.employment_status,student_profiles.employment_status),emergency_contact_name=COALESCE(EXCLUDED.emergency_contact_name,student_profiles.emergency_contact_name),emergency_contact_phone=COALESCE(EXCLUDED.emergency_contact_phone,student_profiles.emergency_contact_phone),previous_training=COALESCE(EXCLUDED.previous_training,student_profiles.previous_training),support_needs=COALESCE(EXCLUDED.support_needs,student_profiles.support_needs),profile_complete=TRUE',
    [req.user.id,d.id_number||null,d.date_of_birth||null,d.gender||null,d.nationality||null,d.address||null,d.municipality||null,d.province||null,d.highest_qualification||null,d.employment_status||null,d.emergency_contact_name||null,d.emergency_contact_phone||null,d.previous_training||null,d.support_needs||null]);
  res.json({message:'Learner profile updated.'});
}));
app.get('/api/student/learning', auth, roles('student'), wrap(async (req, res) => {
  const q = await pool.query("SELECT lm.*,c.title course_title,COALESCE(mp.status,'not_started') status,mp.completed_at FROM enrolments e JOIN learning_modules lm ON lm.course_id=e.course_id JOIN courses c ON c.id=e.course_id LEFT JOIN module_progress mp ON mp.module_id=lm.id AND mp.student_id=e.student_id WHERE e.student_id=$1 ORDER BY c.title,lm.sequence_no", [req.user.id]);
  res.json({ modules: q.rows });
}));
app.patch('/api/student/learning/:moduleId', auth, roles('student'), wrap(async (req, res) => {
  const status = ['in_progress','completed'].includes(req.body.status) ? req.body.status : 'in_progress';
  const allowed = await pool.query('SELECT lm.id FROM learning_modules lm JOIN enrolments e ON e.course_id=lm.course_id WHERE lm.id=$1 AND e.student_id=$2', [req.params.moduleId, req.user.id]);
  if (!allowed.rowCount) return res.status(403).json({ error: 'This module is not part of your enrolment.' });
  await pool.query("INSERT INTO module_progress(student_id,module_id,status,completed_at) VALUES($1,$2,$3,CASE WHEN $3='completed' THEN NOW() END) ON CONFLICT(student_id,module_id) DO UPDATE SET status=EXCLUDED.status,completed_at=EXCLUDED.completed_at", [req.user.id, req.params.moduleId, status]);
  res.json({ message: 'Learning progress saved.' });
}));
app.get('/api/certificates/verify/:code', wrap(async (req, res) => {
  const q = await pool.query('SELECT ce.certificate_number,ce.issue_date,ce.expiry_date,ce.result,ce.status,u.full_name,c.title course_title FROM certificates ce JOIN users u ON u.id=ce.student_id JOIN courses c ON c.id=ce.course_id WHERE ce.verification_code=$1', [req.params.code]);
  if (!q.rowCount) return res.status(404).json({ valid: false, message: 'No certificate matches this verification code.' });
  const c = q.rows[0];
  res.json({ valid: c.status === 'issued' && (!c.expiry_date || new Date(c.expiry_date) >= new Date()), certificate: c });
}));

app.get('/api/jobs', wrap(async (req, res) => {
  const q = await pool.query("SELECT id,title,organisation,location,description,requirements,closing_date,external_url FROM job_opportunities WHERE status='published' AND (closing_date IS NULL OR closing_date>=CURRENT_DATE) ORDER BY created_at DESC");
  res.json({ jobs: q.rows });
}));
app.post('/api/jobs/:id/apply', auth, roles('student'), wrap(async (req, res) => {
  try {
    const q = await pool.query("INSERT INTO job_applications(job_id,student_id,cover_note) SELECT id,$2,$3 FROM job_opportunities WHERE id=$1 AND status='published' RETURNING id,status,created_at", [req.params.id, req.user.id, String(req.body.cover_note || '').slice(0, 3000)]);
    if (!q.rowCount) return res.status(404).json({ error: 'Opportunity not found.' });
    res.status(201).json({ application: q.rows[0] });
  } catch (error) {
    if (error.code === '23505') return res.status(409).json({ error: 'You have already applied.' });
    throw error;
  }
}));

app.post('/api/employer/jobs', auth, roles('employer'), wrap(async (req,res) => {
  const p=z.object({title:z.string().min(3),organisation:z.string().min(2),location:z.string().optional(),description:z.string().min(20),requirements:z.string().optional(),closing_date:z.string().optional(),external_url:z.string().url().optional()}).safeParse(req.body);
  if(!p.success)return res.status(400).json({error:'Invalid vacancy details.'});
  const d=p.data;
  const q=await pool.query("INSERT INTO job_opportunities(employer_id,title,organisation,location,description,requirements,closing_date,external_url,status) VALUES($1,$2,$3,$4,$5,$6,$7,$8,'draft') RETURNING *",[req.user.id,d.title,d.organisation,d.location||null,d.description,d.requirements||null,d.closing_date||null,d.external_url||null]);
  await audit(req.user.id,'job.created','job',q.rows[0].id);
  res.status(201).json({job:q.rows[0]});
}));
app.get('/api/employer/jobs', auth, roles('employer'), wrap(async (req,res) => {
  const q=await pool.query('SELECT * FROM job_opportunities WHERE employer_id=$1 ORDER BY created_at DESC',[req.user.id]);
  res.json({jobs:q.rows});
}));
app.get('/api/employer/applications', auth, roles('employer'), wrap(async (req,res) => {
  const q=await pool.query('SELECT ja.*,j.title job_title,u.full_name student_name,u.email student_email FROM job_applications ja JOIN job_opportunities j ON j.id=ja.job_id JOIN users u ON u.id=ja.student_id WHERE j.employer_id=$1 ORDER BY ja.created_at DESC',[req.user.id]);
  res.json({applications:q.rows});
}));
app.patch('/api/employer/applications/:id', auth, roles('employer'), wrap(async (req,res) => {
  const status=['reviewing','shortlisted','interview','offered','declined'].includes(req.body.status)?req.body.status:null;
  if(!status)return res.status(400).json({error:'Invalid application status.'});
  const q=await pool.query('UPDATE job_applications ja SET status=$2 FROM job_opportunities j WHERE ja.id=$1 AND j.id=ja.job_id AND j.employer_id=$3 RETURNING ja.*',[req.params.id,status,req.user.id]);
  if(!q.rowCount)return res.status(404).json({error:'Application not found.'});
  res.json({application:q.rows[0]});
}));
app.get('/api/admin/jobs', auth, roles('administrator'), wrap(async (req,res) => {
  const q=await pool.query('SELECT j.*,u.email employer_email FROM job_opportunities j LEFT JOIN users u ON u.id=j.employer_id ORDER BY j.created_at DESC');
  res.json({jobs:q.rows});
}));
app.post('/api/admin/jobs/:id/publish', auth, roles('administrator'), wrap(async (req,res) => {
  const q=await pool.query("UPDATE job_opportunities SET status='published' WHERE id=$1 RETURNING *",[req.params.id]);
  if(!q.rowCount)return res.status(404).json({error:'Job opportunity not found.'});
  await audit(req.user.id,'job.published','job',req.params.id);
  res.json({job:q.rows[0]});
}));

/* Complete core administration endpoints used by the staff console. */
app.get('/api/admin/courses', auth, roles('administrator','facilitator','assessor'), wrap(async(req,res) => {
  const q=await pool.query('SELECT c.*,cc.name category FROM courses c LEFT JOIN course_categories cc ON cc.id=c.category_id ORDER BY cc.name,c.title');
  res.json({courses:q.rows});
}));
app.post('/api/admin/courses', auth, roles('administrator'), wrap(async(req,res) => {
  const p=z.object({
    code:z.string().min(2).max(40).transform(v=>v.trim().toUpperCase()),
    title:z.string().min(3).max(180),
    category:z.string().min(2).max(120),
    description:z.string().min(20).max(5000),
    duration:z.string().max(100).optional(),
    entry_requirements:z.string().max(2000).optional(),
    accreditation_status:z.string().max(100).optional(),
    accrediting_body:z.string().max(160).optional(),
    indicative_fee:z.coerce.number().nonnegative().max(10000000).optional(),
    is_published:z.boolean().default(false)
  }).safeParse(req.body);
  if(!p.success)return res.status(400).json({error:'Provide a course code, title, category and description of at least 20 characters.'});
  const d=p.data, client=await pool.connect();
  let course;
  try{
    await client.query('BEGIN');
    const category=await client.query('INSERT INTO course_categories(name) VALUES($1) ON CONFLICT(name) DO UPDATE SET name=EXCLUDED.name RETURNING id',[d.category]);
    const q=await client.query('INSERT INTO courses(code,title,category_id,description,duration,entry_requirements,accreditation_status,accrediting_body,indicative_fee,is_published) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) RETURNING *',
      [d.code,d.title,category.rows[0].id,d.description,d.duration||null,d.entry_requirements||null,d.accreditation_status||'Not yet confirmed',d.accrediting_body||null,d.indicative_fee??null,d.is_published]);
    course=q.rows[0];
    await client.query('COMMIT');
  }catch(error){await client.query('ROLLBACK');if(error.code==='23505')return res.status(409).json({error:'A programme with this course code already exists.'});throw error;}
  finally{client.release();}
  await audit(req.user.id,'course.created','course',course.id,{code:d.code,is_published:d.is_published});
  res.status(201).json({course});
}));
app.get('/api/admin/attendance/sessions', auth, roles('administrator','facilitator'), wrap(async(req,res) => {
  const q=await pool.query(`SELECT s.*,c.title course_title,c.code course_code,
    (SELECT COUNT(*)::int FROM attendance_records r WHERE r.session_id=s.id) recorded
    FROM attendance_sessions s JOIN courses c ON c.id=s.course_id
    ORDER BY s.session_date DESC,s.created_at DESC`);
  res.json({sessions:q.rows});
}));
app.post('/api/admin/attendance/sessions', auth, roles('administrator','facilitator'), wrap(async(req,res) => {
  const p=z.object({
    course_id:z.coerce.number().int().positive(),
    session_date:z.string().regex(/^\d{4}-\d{2}-\d{2}$/),
    cohort:z.string().max(100).optional(),
    topic:z.string().max(240).optional()
  }).safeParse(req.body);
  if(!p.success)return res.status(400).json({error:'Select a programme and valid session date.'});
  const d=p.data;
  const q=await pool.query('INSERT INTO attendance_sessions(course_id,cohort,session_date,topic,facilitator_id) VALUES($1,$2,$3,$4,$5) RETURNING *',
    [d.course_id,d.cohort||null,d.session_date,d.topic||null,req.user.id]);
  await audit(req.user.id,'attendance_session.created','attendance_session',q.rows[0].id,{course_id:d.course_id,session_date:d.session_date});
  res.status(201).json({session:q.rows[0]});
}));
app.post('/api/admin/attendance/sessions/:id/records', auth, roles('administrator','facilitator'), wrap(async(req,res) => {
  const p=z.object({records:z.array(z.object({
    student_id:z.coerce.number().int().positive(),
    status:z.enum(['present','absent','late','excused']),
    notes:z.string().max(1000).optional()
  })).max(1000)}).safeParse(req.body);
  if(!p.success)return res.status(400).json({error:'Provide valid attendance records.'});
  const session=await pool.query('SELECT id,course_id,cohort FROM attendance_sessions WHERE id=$1',[req.params.id]);
  if(!session.rowCount)return res.status(404).json({error:'Attendance session not found.'});
  const client=await pool.connect();
  try{
    await client.query('BEGIN');
    for(const record of p.data.records){
      const eligible=await client.query("SELECT id FROM enrolments WHERE student_id=$1 AND course_id=$2 AND status='active' AND ($3::text IS NULL OR cohort=$3) LIMIT 1",
        [record.student_id,session.rows[0].course_id,session.rows[0].cohort||null]);
      if(!eligible.rowCount)throw Object.assign(new Error('A selected learner is not actively enrolled in this session cohort.'),{statusCode:400});
      await client.query('INSERT INTO attendance_records(session_id,student_id,status,notes) VALUES($1,$2,$3,$4) ON CONFLICT(session_id,student_id) DO UPDATE SET status=EXCLUDED.status,notes=EXCLUDED.notes,recorded_at=NOW()',
        [req.params.id,record.student_id,record.status,record.notes||null]);
    }
    await client.query('COMMIT');
  }catch(error){await client.query('ROLLBACK');if(error.statusCode===400)return res.status(400).json({error:error.message});throw error;}
  finally{client.release();}
  await audit(req.user.id,'attendance.records_saved','attendance_session',req.params.id,{record_count:p.data.records.length});
  res.json({message:'Attendance records saved.',count:p.data.records.length});
}));
app.get('/api/admin/assessments', auth, roles('administrator','assessor','facilitator'), wrap(async(req,res) => {
  const q=await pool.query('SELECT a.*,c.title course_title,c.code course_code,u.full_name assessor_name FROM assessments a JOIN courses c ON c.id=a.course_id LEFT JOIN users u ON u.id=a.assessor_id ORDER BY a.created_at DESC');
  res.json({assessments:q.rows});
}));
app.post('/api/admin/assessments', auth, roles('administrator','assessor'), wrap(async(req,res) => {
  const p=z.object({
    course_id:z.coerce.number().int().positive(),
    title:z.string().min(3).max(180),
    description:z.string().max(3000).optional(),
    due_date:z.string().regex(/^\d{4}-\d{2}-\d{2}$/).optional(),
    max_mark:z.coerce.number().positive().max(100000)
  }).safeParse(req.body);
  if(!p.success)return res.status(400).json({error:'Provide a programme, assessment title and valid maximum mark.'});
  const d=p.data;
  const q=await pool.query('INSERT INTO assessments(course_id,title,description,due_date,assessor_id,max_mark) VALUES($1,$2,$3,$4,$5,$6) RETURNING *',
    [d.course_id,d.title,d.description||null,d.due_date||null,req.user.id,d.max_mark]);
  await audit(req.user.id,'assessment.created','assessment',q.rows[0].id,{course_id:d.course_id});
  res.status(201).json({assessment:q.rows[0]});
}));
app.post('/api/admin/assessments/:id/results', auth, roles('administrator','assessor'), wrap(async(req,res) => {
  const p=z.object({student_id:z.coerce.number().int().positive(),mark:z.coerce.number().nonnegative(),feedback:z.string().max(3000).optional()}).safeParse(req.body);
  if(!p.success)return res.status(400).json({error:'Provide a learner and a valid assessment mark.'});
  const assessment=await pool.query('SELECT id,course_id,max_mark,assessor_id FROM assessments WHERE id=$1',[req.params.id]);
  if(!assessment.rowCount)return res.status(404).json({error:'Assessment not found.'});
  const a=assessment.rows[0];
  if(req.user.role==='assessor' && String(a.assessor_id)!==String(req.user.id))return res.status(403).json({error:'You can only mark assessments assigned to your assessor account.'});
  if(Number(p.data.mark)>Number(a.max_mark))return res.status(400).json({error:'The mark cannot exceed the maximum mark for this assessment.'});
  const enrolled=await pool.query("SELECT id FROM enrolments WHERE student_id=$1 AND course_id=$2 AND status IN ('active','completed') LIMIT 1",[p.data.student_id,a.course_id]);
  if(!enrolled.rowCount)return res.status(409).json({error:'The selected learner is not enrolled in this programme.'});
  const q=await pool.query("INSERT INTO assessment_results(assessment_id,student_id,mark,feedback,status,marked_by) VALUES($1,$2,$3,$4,'marked',$5) ON CONFLICT(assessment_id,student_id) DO UPDATE SET mark=EXCLUDED.mark,feedback=EXCLUDED.feedback,status='marked',marked_by=EXCLUDED.marked_by,updated_at=NOW() RETURNING *",
    [req.params.id,p.data.student_id,p.data.mark,p.data.feedback||null,req.user.id]);
  await audit(req.user.id,'assessment.result_saved','assessment_result',q.rows[0].id,{assessment_id:req.params.id,student_id:p.data.student_id,mark:p.data.mark});
  res.json({result:q.rows[0]});
}));
app.get('/api/admin/invoices', auth, roles('administrator','finance'), wrap(async(req,res) => {
  const q=await pool.query(`SELECT i.*,u.full_name student_name,u.email,aa.reference application_reference,aa.applicant_name,
    COALESCE((SELECT SUM(p.amount) FROM payments p WHERE p.invoice_id=i.id AND p.status='recorded'),0)::numeric(12,2) paid_amount
    FROM invoices i LEFT JOIN users u ON u.id=i.student_id
    LEFT JOIN admissions_applications aa ON aa.id=i.admission_application_id
    ORDER BY i.created_at DESC`);
  res.json({invoices:q.rows});
}));
app.post('/api/admin/invoices', auth, roles('administrator','finance'), wrap(async(req,res) => {
  const p=z.object({
    student_id:z.coerce.number().int().positive(),
    description:z.string().min(3).max(240),
    amount:z.coerce.number().positive().max(10000000),
    due_date:z.string().regex(/^\d{4}-\d{2}-\d{2}$/).optional()
  }).safeParse(req.body);
  if(!p.success)return res.status(400).json({error:'Provide a learner, description, positive amount and valid due date.'});
  const d=p.data;
  const q=await pool.query("INSERT INTO invoices(invoice_number,student_id,description,amount,due_date,status) VALUES($1,$2,$3,$4,$5,'issued') RETURNING *",
    [ref('LGS-INV'),d.student_id,d.description,d.amount,d.due_date||null]);
  await audit(req.user.id,'invoice.created','invoice',q.rows[0].id,{student_id:d.student_id,amount:d.amount});
  res.status(201).json({invoice:q.rows[0]});
}));
app.post('/api/admin/invoices/:id/payments', auth, roles('administrator','finance'), wrap(async(req,res) => {
  const p=z.object({amount:z.coerce.number().positive().max(10000000),method:z.string().max(60).optional(),provider_reference:z.string().max(160).optional()}).safeParse(req.body);
  if(!p.success)return res.status(400).json({error:'Provide a valid payment amount.'});
  const client=await pool.connect();
  let result;
  try{
    await client.query('BEGIN');
    const invoice=await client.query('SELECT id,amount,status FROM invoices WHERE id=$1 FOR UPDATE',[req.params.id]);
    if(!invoice.rowCount){await client.query('ROLLBACK');return res.status(404).json({error:'Invoice not found.'});}
    if(['cancelled','paid','draft'].includes(invoice.rows[0].status)){await client.query('ROLLBACK');return res.status(409).json({error:'This invoice cannot accept another payment.'});}
    const paid=await client.query("SELECT COALESCE(SUM(amount),0)::numeric(12,2) total FROM payments WHERE invoice_id=$1 AND status='recorded'",[req.params.id]);
    const remaining=Number(invoice.rows[0].amount)-Number(paid.rows[0].total);
    if(p.data.amount>remaining+0.00001){await client.query('ROLLBACK');return res.status(409).json({error:'The payment exceeds the outstanding invoice balance.'});}
    const payment=await client.query("INSERT INTO payments(invoice_id,amount,method,provider_reference,status,recorded_by) VALUES($1,$2,$3,$4,'recorded',$5) RETURNING *",
      [req.params.id,p.data.amount,p.data.method||null,p.data.provider_reference||null,req.user.id]);
    const newPaid=Number(paid.rows[0].total)+Number(p.data.amount);
    const newStatus=newPaid+0.00001>=Number(invoice.rows[0].amount)?'paid':'part_paid';
    await client.query('UPDATE invoices SET status=$2 WHERE id=$1',[req.params.id,newStatus]);
    result=payment.rows[0];
    await client.query('COMMIT');
  }catch(error){await client.query('ROLLBACK');throw error;}
  finally{client.release();}
  await audit(req.user.id,'payment.recorded','payment',result.id,{invoice_id:req.params.id,amount:p.data.amount});
  res.status(201).json({payment:result});
}));
app.get('/api/admin/bursaries', auth, roles('administrator','finance'), wrap(async(req,res) => {
  const q=await pool.query('SELECT b.*,p.name provider_name FROM bursaries b LEFT JOIN bursary_providers p ON p.id=b.provider_id ORDER BY b.created_at DESC');
  res.json({bursaries:q.rows});
}));
app.post('/api/admin/bursaries', auth, roles('administrator'), wrap(async(req,res) => {
  const p=z.object({
    title:z.string().min(3).max(180),
    description:z.string().min(20).max(5000),
    provider_name:z.string().min(2).max(180),
    external_url:z.string().url().optional(),
    closes_at:z.string().regex(/^\d{4}-\d{2}-\d{2}$/).optional(),
    funding_value:z.string().max(160).optional(),
    eligibility:z.array(z.string().max(300)).max(30).optional(),
    supported_fields:z.array(z.string().max(160)).max(50).optional(),
    coverage:z.array(z.string().max(160)).max(30).optional(),
    study_level:z.array(z.string().max(100)).max(20).optional(),
    province:z.array(z.string().max(100)).max(20).optional(),
    application_instructions:z.string().max(3000).optional()
  }).safeParse(req.body);
  if(!p.success)return res.status(400).json({error:'Provide opportunity title, provider and a description of at least 20 characters.'});
  const d=p.data, client=await pool.connect();
  let bursary;
  try{
    await client.query('BEGIN');
    const provider=await client.query('INSERT INTO bursary_providers(name) VALUES($1) ON CONFLICT(name) DO UPDATE SET name=EXCLUDED.name RETURNING id',[d.provider_name]);
    const q=await client.query("INSERT INTO bursaries(provider_id,title,description,eligibility,supported_fields,coverage,funding_value,study_level,province,closes_at,external_url,application_instructions,status) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,'draft') RETURNING *",
      [provider.rows[0].id,d.title,d.description,d.eligibility||[],d.supported_fields||[],d.coverage||[],d.funding_value||null,d.study_level||[],d.province||[],d.closes_at||null,d.external_url||null,d.application_instructions||null]);
    bursary=q.rows[0];
    await client.query('COMMIT');
  }catch(error){await client.query('ROLLBACK');throw error;}
  finally{client.release();}
  await audit(req.user.id,'bursary.created','bursary',bursary.id);
  res.status(201).json({bursary});
}));
app.patch('/api/admin/bursaries/:id', auth, roles('administrator'), wrap(async(req,res) => {
  const p=z.object({status:z.enum(['draft','open','closed','awarded'])}).safeParse(req.body);
  if(!p.success)return res.status(400).json({error:'Choose a valid funding opportunity status.'});
  if(p.data.status==='open'){
    const ready=await pool.query("SELECT id FROM bursaries WHERE id=$1 AND provider_id IS NOT NULL AND external_url IS NOT NULL AND closes_at IS NOT NULL AND closes_at>=CURRENT_DATE",[req.params.id]);
    if(!ready.rowCount)return res.status(409).json({error:'Add a verified provider, official application URL and a future closing date before publishing.'});
  }
  const q=await pool.query('UPDATE bursaries SET status=$2,verified_at=CASE WHEN $2=\'open\' THEN NOW() ELSE verified_at END,verified_by=CASE WHEN $2=\'open\' THEN $3 ELSE verified_by END,updated_at=NOW() WHERE id=$1 RETURNING *',[req.params.id,p.data.status,req.user.id]);
  if(!q.rowCount)return res.status(404).json({error:'Funding opportunity not found.'});
  await audit(req.user.id,'bursary.status_changed','bursary',req.params.id,{status:p.data.status});
  res.json({bursary:q.rows[0]});
}));
app.get('/api/admin/bursary-applications', auth, roles('administrator','finance'), wrap(async(req,res) => {
  const q=await pool.query('SELECT ba.*,u.full_name student_name,u.email,b.title bursary_title FROM bursary_applications ba JOIN users u ON u.id=ba.student_id JOIN bursaries b ON b.id=ba.bursary_id ORDER BY ba.created_at DESC');
  res.json({applications:q.rows});
}));
app.patch('/api/admin/bursary-applications/:id', auth, roles('administrator'), wrap(async(req,res) => {
  const p=z.object({status:z.enum(['submitted','screening','shortlisted','approved','declined','waitlisted']),reviewer_notes:z.string().max(3000).optional()}).safeParse(req.body);
  if(!p.success)return res.status(400).json({error:'Choose a valid funding application status.'});
  const q=await pool.query('UPDATE bursary_applications SET status=$2,reviewer_notes=COALESCE($3,reviewer_notes),updated_at=NOW() WHERE id=$1 RETURNING *',[req.params.id,p.data.status,p.data.reviewer_notes??null]);
  if(!q.rowCount)return res.status(404).json({error:'Funding application not found.'});
  await audit(req.user.id,'bursary_application.reviewed','bursary_application',req.params.id,{status:p.data.status});
  res.json({application:q.rows[0]});
}));
app.post('/api/admin/announcements', auth, roles('administrator'), wrap(async(req,res) => {
  const p=z.object({title:z.string().min(3).max(180),body:z.string().min(5).max(5000),audience:z.enum(['all','student','facilitator','assessor','employer','finance']).default('all')}).safeParse(req.body);
  if(!p.success)return res.status(400).json({error:'Provide an announcement title and message.'});
  const q=await pool.query('INSERT INTO announcements(title,body,audience,published,created_by) VALUES($1,$2,$3,FALSE,$4) RETURNING *',[p.data.title,p.data.body,p.data.audience,req.user.id]);
  await audit(req.user.id,'announcement.created','announcement',q.rows[0].id,{audience:p.data.audience});
  res.status(201).json({announcement:q.rows[0]});
}));

app.get('/api/admin/overview', auth, roles('administrator','finance','facilitator','assessor'), wrap(async (req, res) => {
  const [
    users,courses,admissions,bursaries,openBursaries,enrolments,payments,
    students,applications,businessSupport,attendance,assessments,certificates,
    invoices,jobs,jobApplications,employers,modules
  ] = await Promise.all([
    pool.query('SELECT role,COUNT(*)::int count FROM users GROUP BY role'),
    pool.query('SELECT COUNT(*)::int count,COUNT(*) FILTER (WHERE is_published=TRUE)::int published FROM courses'),
    pool.query('SELECT status,COUNT(*)::int count FROM admissions_applications GROUP BY status ORDER BY status'),
    pool.query('SELECT status,COUNT(*)::int count FROM bursary_applications GROUP BY status ORDER BY status'),
    pool.query("SELECT COUNT(*)::int count FROM bursaries WHERE status='open' AND (closes_at IS NULL OR closes_at>=CURRENT_DATE)"),
    pool.query('SELECT status,COUNT(*)::int count FROM enrolments GROUP BY status ORDER BY status'),
    pool.query("SELECT COALESCE(SUM(amount),0)::numeric(14,2) amount FROM payments WHERE status='recorded'"),
    pool.query("SELECT COUNT(*)::int count FROM users WHERE role='student'"),
    pool.query('SELECT COUNT(*)::int count FROM admissions_applications'),
    pool.query('SELECT status,COUNT(*)::int count FROM business_support_applications GROUP BY status ORDER BY status'),
    pool.query('SELECT COUNT(*)::int sessions,(SELECT COUNT(*)::int FROM attendance_records) records FROM attendance_sessions'),
    pool.query('SELECT COUNT(*)::int count FROM assessments'),
    pool.query('SELECT COUNT(*)::int count FROM certificates WHERE status=\'issued\''),
    pool.query("SELECT COUNT(*)::int count,COALESCE(SUM(i.amount-(SELECT COALESCE(SUM(p.amount),0) FROM payments p WHERE p.invoice_id=i.id AND p.status='recorded')),0)::numeric(14,2) outstanding FROM invoices i WHERE i.status NOT IN ('cancelled','paid')"),
    pool.query("SELECT COUNT(*)::int count,COUNT(*) FILTER (WHERE status='published')::int published FROM job_opportunities"),
    pool.query('SELECT COUNT(*)::int count FROM job_applications'),
    pool.query("SELECT COUNT(*)::int count FROM users WHERE role='employer' AND is_active=TRUE"),
    pool.query('SELECT COUNT(*)::int count FROM learning_modules')
  ]);
  res.json({
    users:users.rows,courses:courses.rows[0].count,publishedCourses:courses.rows[0].published,
    admissions:admissions.rows,admissionApplications:applications.rows[0].count,
    bursaryApplications:bursaries.rows,openBursaries:openBursaries.rows[0].count,
    enrolments:enrolments.rows,recordedPayments:payments.rows[0].amount,
    students:students.rows[0].count,businessSupport:businessSupport.rows,
    attendanceSessions:attendance.rows[0].sessions,attendanceRecords:attendance.rows[0].records,
    assessments:assessments.rows[0].count,certificates:certificates.rows[0].count,
    invoices:invoices.rows[0].count,outstandingInvoices:invoices.rows[0].outstanding,
    jobs:jobs.rows[0].count,publishedJobs:jobs.rows[0].published,
    jobApplications:jobApplications.rows[0].count,employers:employers.rows[0].count,
    learningModules:modules.rows[0].count
  });
}));


app.get('/api/admin/career-support', auth, roles('administrator','facilitator'), wrap(async (req,res) => {
  const q = await pool.query(`SELECT r.*,u.full_name reviewer_name,
    d.id cv_document_id,d.original_filename cv_filename,d.file_size cv_file_size,d.uploaded_at cv_uploaded_at
    FROM career_support_requests r
    LEFT JOIN users u ON u.id=r.reviewed_by
    LEFT JOIN career_support_documents d ON d.request_id=r.id
    ORDER BY r.created_at DESC LIMIT 1000`);
  res.json({ requests:q.rows });
}));
app.get('/api/admin/career-support/:id/cv', auth, roles('administrator','facilitator'), wrap(async (req,res) => {
  const q=await pool.query('SELECT original_filename,mime_type,file_size,file_data FROM career_support_documents WHERE request_id=$1',[req.params.id]);
  if(!q.rowCount)return res.status(404).json({error:'No CV is attached to this career-support request.'});
  const document=q.rows[0];
  const filename=document.original_filename.replace(/[\\r\\n"]/g,'_');
  await audit(req.user.id,'career_support.cv_downloaded','career_support_request',req.params.id,{filename});
  res.setHeader('Content-Type',document.mime_type);
  res.setHeader('Content-Length',String(document.file_size));
  res.setHeader('Content-Disposition','attachment; filename="' + filename + '"');
  res.setHeader('Cache-Control','private, no-store');
  res.setHeader('X-Content-Type-Options','nosniff');
  res.send(document.file_data);
}));
app.patch('/api/admin/career-support/:id', auth, roles('administrator','facilitator'), wrap(async (req,res) => {
  const parsed=z.object({
    status:z.enum(['new','contacted','consultation_scheduled','awaiting_documents','cv_review','active_support','paused','placed','closed']),
    reviewer_notes:z.string().max(3000).optional()
  }).safeParse(req.body);
  if(!parsed.success)return res.status(400).json({error:'Choose a valid career-support status.'});
  const q=await pool.query(
    'UPDATE career_support_requests SET status=$2,reviewer_notes=COALESCE($3,reviewer_notes),reviewed_by=$4,updated_at=NOW() WHERE id=$1 RETURNING id,reference,status,reviewer_notes,updated_at',
    [req.params.id,parsed.data.status,parsed.data.reviewer_notes??null,req.user.id]
  );
  if(!q.rowCount)return res.status(404).json({error:'Career-support request not found.'});
  await audit(req.user.id,'career_support.reviewed','career_support_request',req.params.id,{status:parsed.data.status});
  res.json({request:q.rows[0]});
}));

app.get('/api/admin/business-support-applications', auth, roles('administrator','facilitator'), wrap(async (req, res) => {
  const q = await pool.query(`SELECT b.id,b.reference,b.full_name,b.email,b.phone,b.business_name,b.industry,b.business_stage,b.support_needs,b.details,b.status,b.reviewer_notes,b.created_at,b.updated_at,COALESCE((SELECT json_agg(json_build_object('id',d.id,'original_filename',d.original_filename,'mime_type',d.mime_type,'file_size',d.file_size,'uploaded_at',d.uploaded_at) ORDER BY d.uploaded_at) FROM business_support_documents d WHERE d.application_id=b.id),'[]'::json) documents FROM business_support_applications b ORDER BY b.created_at DESC LIMIT 500`);
  res.json({ applications: q.rows });
}));

app.get('/api/admin/business-support-applications/:id/documents/:documentId', auth, roles('administrator','facilitator'), wrap(async (req,res) => {
  const q = await pool.query('SELECT original_filename,mime_type,file_size,file_data FROM business_support_documents WHERE id=$1 AND application_id=$2',[req.params.documentId,req.params.id]);
  if (!q.rowCount) return res.status(404).json({error:'Supporting document not found.'});
  const document=q.rows[0];
  const filename=document.original_filename.replace(/[\\r\\n"]/g,'_');
  await audit(req.user.id,'business_support.document_downloaded','business_support_application',req.params.id,{filename,document_id:req.params.documentId});
  res.setHeader('Content-Type',document.mime_type);
  res.setHeader('Content-Length',String(document.file_size));
  res.setHeader('Content-Disposition','attachment; filename="' + filename + '"');
  res.setHeader('Cache-Control','private, no-store');
  res.setHeader('X-Content-Type-Options','nosniff');
  res.send(document.file_data);
}));
app.patch('/api/admin/business-support-applications/:id', auth, roles('administrator','facilitator'), wrap(async (req, res) => {
  const parsed = z.object({ status: z.enum(BUSINESS_SUPPORT_STATUSES), reviewer_notes: z.string().max(3000).optional() }).safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error:'Choose a valid business-support status.' });
  const q = await pool.query('UPDATE business_support_applications SET status=$2,reviewer_notes=COALESCE($3,reviewer_notes),reviewed_by=$4,updated_at=NOW() WHERE id=$1 RETURNING id,reference,status,reviewer_notes,updated_at',
    [req.params.id,parsed.data.status,parsed.data.reviewer_notes ?? null,req.user.id]);
  if (!q.rowCount) return res.status(404).json({ error:'Business-support enquiry not found.' });
  await audit(req.user.id,'business_support.reviewed','business_support_application',req.params.id,{status:parsed.data.status});
  res.json({ application:q.rows[0] });
}));
app.get('/api/admin/users', auth, roles('administrator'), wrap(async (req, res) => {
  const q = await pool.query('SELECT id,full_name,email,phone,role,is_active,created_at FROM users ORDER BY created_at DESC LIMIT 500');
  res.json({ users: q.rows });
}));
app.post('/api/admin/users', auth, roles('administrator'), wrap(async (req, res) => {
  const parsed = z.object({
    full_name: z.string().min(2).max(120),
    email: z.string().email(),
    phone: z.string().max(30).optional().default(''),
    password: z.string().min(12).max(128),
    role: z.literal('administrator')
  }).safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: 'Enter a name, valid email, password of at least 12 characters and administrator role.' });
  const d = parsed.data;
  const passwordHash = await bcrypt.hash(d.password, 12);
  try {
    const q = await pool.query(
      "INSERT INTO users(full_name,email,phone,password_hash,role) VALUES($1,$2,$3,$4,'administrator') RETURNING id,full_name,email,phone,role,is_active,created_at",
      [d.full_name, emailClean(d.email), d.phone || null, passwordHash]
    );
    await pool.query('INSERT INTO student_profiles(user_id) VALUES($1) ON CONFLICT DO NOTHING', [q.rows[0].id]);
    await audit(req.user.id, 'administrator.created', 'user', q.rows[0].id, { email: q.rows[0].email });
    res.status(201).json({ user: q.rows[0], message: 'Administrator account created.' });
  } catch (error) {
    if (error.code === '23505') return res.status(409).json({ error: 'An account with this email already exists.' });
    throw error;
  }
}));
app.patch('/api/admin/users/:id', auth, roles('administrator'), wrap(async (req, res) => {
  const parsed = z.object({ role: z.enum(['student','facilitator','assessor','administrator','finance','employer']).optional(), is_active: z.boolean().optional() }).safeParse(req.body);
  if (!parsed.success || Object.keys(parsed.data || {}).length === 0) return res.status(400).json({ error: 'Provide a valid account change.' });
  const target = await pool.query('SELECT id,role,is_active FROM users WHERE id=$1',[req.params.id]);
  if (!target.rowCount) return res.status(404).json({ error: 'User account not found.' });
  const removesAdminAccess = target.rows[0].role === 'administrator' &&
    ((parsed.data.role !== undefined && parsed.data.role !== 'administrator') || parsed.data.is_active === false);
  if (String(req.params.id) === String(req.user.id) && removesAdminAccess) {
    return res.status(409).json({ error: 'You cannot remove your own active administrator access.' });
  }
  if (removesAdminAccess) {
    const otherAdmins = await pool.query("SELECT COUNT(*)::int count FROM users WHERE role='administrator' AND is_active=TRUE AND id<>$1",[req.params.id]);
    if (otherAdmins.rows[0].count < 1) return res.status(409).json({ error: 'At least one other active administrator must remain on the system.' });
  }
  const q = await pool.query('UPDATE users SET role=COALESCE($2,role),is_active=COALESCE($3,is_active),updated_at=NOW() WHERE id=$1 RETURNING id,full_name,email,role,is_active', [req.params.id, parsed.data.role ?? null, parsed.data.is_active ?? null]);
  await audit(req.user.id, 'user.updated', 'user', req.params.id, parsed.data);
  res.json({ user:q.rows[0], message: 'User updated.' });
}));
app.get('/api/admin/admissions', auth, roles('administrator','facilitator'), wrap(async (req, res) => {
  const q = await pool.query('SELECT a.*,c.title course_title,i.invoice_number application_fee_invoice,i.amount application_fee_amount,i.status application_fee_status,d.id cv_document_id,d.original_filename cv_filename,d.file_size cv_file_size,d.uploaded_at cv_uploaded_at FROM admissions_applications a LEFT JOIN courses c ON c.id=a.course_id LEFT JOIN invoices i ON i.admission_application_id=a.id LEFT JOIN application_documents d ON d.admission_application_id=a.id AND d.document_type=\'cv\' ORDER BY a.created_at DESC LIMIT 1000');
  res.json({ applications: q.rows });
}));
app.get('/api/admin/admissions/:id/cv', auth, roles('administrator','facilitator'), wrap(async (req, res) => {
  const q = await pool.query(
    'SELECT original_filename,mime_type,file_size,file_data FROM application_documents WHERE admission_application_id=$1 AND document_type=$2',
    [req.params.id, 'cv']
  );
  if (!q.rowCount) return res.status(404).json({ error: 'No CV is attached to this application.' });
  const document = q.rows[0];
  const filename = document.original_filename.replace(/[\r\n"]/g, '_');
  await audit(req.user.id, 'admission.cv_downloaded', 'admission', req.params.id, { filename });
  res.setHeader('Content-Type', document.mime_type);
  res.setHeader('Content-Length', String(document.file_size));
  res.setHeader('Content-Disposition', 'attachment; filename="' + filename + '"');
  res.setHeader('Cache-Control', 'private, no-store');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.send(document.file_data);
}));
app.patch('/api/admin/admissions/:id', auth, roles('administrator','facilitator'), wrap(async (req, res) => {
  const allowed = ['received','under_review','shortlisted','accepted','waitlisted','declined','enrolled'];
  if (!allowed.includes(req.body.status)) return res.status(400).json({ error: 'Invalid application status.' });
  const existing = await pool.query('SELECT id,status FROM admissions_applications WHERE id=$1',[req.params.id]);
  if (!existing.rowCount) return res.status(404).json({ error: 'Application not found.' });
  if (existing.rows[0].status === 'awaiting_application_fee' && req.body.status !== 'declined') {
    const fee = await pool.query("SELECT status FROM invoices WHERE admission_application_id=$1 ORDER BY created_at DESC LIMIT 1",[req.params.id]);
    if (!fee.rowCount || fee.rows[0].status !== 'paid') return res.status(409).json({ error: 'The compulsory R250 application fee must be recorded as paid before this application can move into admissions review.' });
  }
  const q = await pool.query('UPDATE admissions_applications SET status=$2,reviewer_notes=COALESCE($3,reviewer_notes),reviewed_by=$4,updated_at=NOW() WHERE id=$1 RETURNING *', [req.params.id, req.body.status, req.body.reviewer_notes || null, req.user.id]);
  await audit(req.user.id, 'admission.reviewed', 'admission', req.params.id, { status: req.body.status });
  res.json({ application: q.rows[0] });
}));
// Registration workflow: a separate fee, verified payment, institutional student number and enrolment.
app.get('/api/admin/registration-settings', auth, roles('administrator','finance'), wrap(async(req,res) => {
  const q=await pool.query('SELECT amount,currency,updated_at FROM registration_fee_settings WHERE id=1');
  res.json({settings:q.rows[0]});
}));
app.patch('/api/admin/registration-settings', auth, roles('administrator'), wrap(async(req,res) => {
  const p=z.object({amount:z.coerce.number().min(0).max(100000),currency:z.literal('ZAR')}).safeParse(req.body);
  if(!p.success)return res.status(400).json({error:'Enter a valid registration fee in ZAR.'});
  const q=await pool.query('UPDATE registration_fee_settings SET amount=$1,currency=$2,updated_by=$3,updated_at=NOW() WHERE id=1 RETURNING amount,currency,updated_at',[p.data.amount,p.data.currency,req.user.id]);
  await audit(req.user.id,'registration_fee.updated','registration_fee','1',{amount:p.data.amount,currency:p.data.currency});
  res.json({settings:q.rows[0]});
}));
app.get('/api/admin/registrations', auth, roles('administrator','finance','facilitator'), wrap(async(req,res) => {
  const q=await pool.query(`SELECT r.*,a.reference admission_reference,a.applicant_name,a.email,a.phone,c.title course_title,c.code course_code,
    u.full_name student_name,sp.student_number
    FROM registration_records r JOIN admissions_applications a ON a.id=r.admission_application_id
    JOIN users u ON u.id=r.student_id LEFT JOIN student_profiles sp ON sp.user_id=u.id
    JOIN courses c ON c.id=a.course_id ORDER BY r.created_at DESC`);
  const settings=await pool.query('SELECT amount,currency FROM registration_fee_settings WHERE id=1');
  res.json({registrations:q.rows,settings:settings.rows[0]});
}));
app.post('/api/admin/registrations/:applicationId/issue-invoice', auth, roles('administrator'), wrap(async(req,res) => {
  const client=await pool.connect();
  try {
    await client.query('BEGIN');
    const a=await client.query(`SELECT id,student_id,course_id,status FROM admissions_applications WHERE id=$1 FOR UPDATE`,[req.params.applicationId]);
    if(!a.rowCount){await client.query('ROLLBACK');return res.status(404).json({error:'Admission application not found.'});}
    if(a.rows[0].status!=='accepted'){await client.query('ROLLBACK');return res.status(409).json({error:'Only an accepted applicant can receive a registration invoice.'});}
    if(!a.rows[0].student_id){await client.query('ROLLBACK');return res.status(409).json({error:'The applicant must complete account registration before formal registration.'});}
    const existing=await client.query('SELECT * FROM registration_records WHERE admission_application_id=$1',[req.params.applicationId]);
    if(existing.rowCount){await client.query('COMMIT');return res.json({registration:existing.rows[0],message:'Registration invoice already exists.'});}
    const fee=await client.query('SELECT amount FROM registration_fee_settings WHERE id=1');
    const amount=Number(fee.rows[0]?.amount||0);
    if(amount<=0){await client.query('ROLLBACK');return res.status(409).json({error:'Set a registration fee greater than zero before issuing invoices.'});}
    const academicYear=new Date().getFullYear();
    const registrationReference=ref('REG'),invoiceNumber=ref('LGS-REG-INV');
    const created=await client.query(`INSERT INTO registration_records(admission_application_id,student_id,registration_reference,invoice_number,fee_amount,academic_year,cohort)
      VALUES($1,$2,$3,$4,$5,$6,$7) RETURNING *`,[a.rows[0].id,a.rows[0].student_id,registrationReference,invoiceNumber,amount,academicYear,String(academicYear)]);
    await client.query('COMMIT');
    await audit(req.user.id,'registration.invoice_issued','registration',created.rows[0].id,{application_id:a.rows[0].id,amount,invoice_number:invoiceNumber});
    res.status(201).json({registration:created.rows[0]});
  } catch(error){await client.query('ROLLBACK');if(error.code==='23505')return res.status(409).json({error:'A registration record already exists for this application.'});throw error;}
  finally{client.release();}
}));
app.patch('/api/admin/registrations/:id/verify-payment', auth, roles('administrator','finance'), wrap(async(req,res) => {
  const client=await pool.connect();
  try{
    await client.query('BEGIN');
    const q=await client.query('SELECT * FROM registration_records WHERE id=$1 FOR UPDATE',[req.params.id]);
    if(!q.rowCount){await client.query('ROLLBACK');return res.status(404).json({error:'Registration record not found.'});}
    const r=q.rows[0];
    if(r.payment_status==='paid'&&r.registration_status==='registered'){await client.query('COMMIT');return res.json({registration:r,message:'Registration is already complete.'});}
    const seq=await client.query(`INSERT INTO student_number_sequence(academic_year,last_value) VALUES($1,1)
      ON CONFLICT(academic_year) DO UPDATE SET last_value=student_number_sequence.last_value+1
      RETURNING last_value`,[r.academic_year]);
    const studentNumber='LGS-'+r.academic_year+'-'+String(seq.rows[0].last_value).padStart(6,'0');
    await client.query('UPDATE student_profiles SET student_number=$2,profile_complete=TRUE WHERE user_id=$1',[r.student_id,studentNumber]);
    const app=await client.query('SELECT course_id,reference FROM admissions_applications WHERE id=$1',[r.admission_application_id]);
    const duplicate=await client.query("SELECT id FROM enrolments WHERE student_id=$1 AND course_id=$2 AND status IN ('active','completed')",[r.student_id,app.rows[0].course_id]);
    if(!duplicate.rowCount)await client.query("INSERT INTO enrolments(student_id,course_id,admission_application_id,cohort,start_date,status) VALUES($1,$2,$3,$4,CURRENT_DATE,'active')",[r.student_id,app.rows[0].course_id,r.admission_application_id,r.cohort||String(r.academic_year)]);
    const updated=await client.query("UPDATE registration_records SET payment_status='paid',registration_status='registered',registered_at=COALESCE(registered_at,NOW()),verified_by=$2 WHERE id=$1 RETURNING *",[r.id,req.user.id]);
    await client.query("UPDATE admissions_applications SET status='enrolled',updated_at=NOW() WHERE id=$1",[r.admission_application_id]);
    await client.query('COMMIT');
    await audit(req.user.id,'registration.payment_verified','registration',r.id,{student_number:studentNumber,invoice_number:r.invoice_number});
    res.json({registration:updated.rows[0],student_number:studentNumber,message:'Payment verified. Student number allocated and enrolment activated.'});
  }catch(error){await client.query('ROLLBACK');throw error;}finally{client.release();}
}));
app.get('/api/student/proof-of-registration', auth, roles('student'), wrap(async(req,res) => {
  const q=await pool.query(`SELECT r.registration_reference,r.invoice_number,r.fee_amount,r.academic_year,r.cohort,r.registered_at,
    sp.student_number,u.full_name,u.email,u.phone,c.title course_title,c.code course_code,a.reference admission_reference
    FROM registration_records r JOIN users u ON u.id=r.student_id JOIN student_profiles sp ON sp.user_id=u.id
    JOIN admissions_applications a ON a.id=r.admission_application_id JOIN courses c ON c.id=a.course_id
    WHERE r.student_id=$1 AND r.payment_status='paid' AND r.registration_status='registered' ORDER BY r.registered_at DESC`,[req.user.id]);
  res.json({registrations:q.rows});
}));

app.get('/api/admin/students', auth, roles('administrator','facilitator','assessor','finance'), wrap(async(req,res) => {
  if(req.user.role==='finance'){
    const q=await pool.query(`SELECT u.id,u.full_name,u.email,u.phone,u.is_active,u.created_at,sp.student_number
      FROM users u LEFT JOIN student_profiles sp ON sp.user_id=u.id
      WHERE u.role='student' ORDER BY u.created_at DESC LIMIT 1000`);
    return res.json({students:q.rows});
  }
  const q=await pool.query(`SELECT u.id,u.full_name,u.email,u.phone,u.role,u.is_active,u.created_at,
    sp.student_number,sp.id_number,sp.date_of_birth,sp.gender,sp.address,sp.province,sp.municipality,
    sp.nationality,sp.highest_qualification,sp.employment_status,sp.emergency_contact_name,
    sp.emergency_contact_phone,sp.previous_training,sp.support_needs,sp.profile_complete,
    (SELECT COUNT(*)::int FROM enrolments e WHERE e.student_id=u.id AND e.status='active') active_enrolments
    FROM users u LEFT JOIN student_profiles sp ON sp.user_id=u.id
    WHERE u.role='student' ORDER BY u.created_at DESC LIMIT 1000`);
  res.json({students:q.rows});
}));
app.get('/api/admin/enrolments', auth, roles('administrator','facilitator','finance'), wrap(async(req,res) => {
  const q=await pool.query(`SELECT e.*,u.full_name student_name,u.email student_email,sp.student_number,
    c.title course_title,c.code course_code,a.reference admission_reference
    FROM enrolments e JOIN users u ON u.id=e.student_id JOIN courses c ON c.id=e.course_id
    LEFT JOIN student_profiles sp ON sp.user_id=u.id
    LEFT JOIN admissions_applications a ON a.id=e.admission_application_id
    ORDER BY e.created_at DESC`);
  res.json({enrolments:q.rows});
}));
app.post('/api/admin/enrolments', auth, roles('administrator'), wrap(async (req, res) => {
  const parsed = z.object({
    student_id: z.coerce.number().int().positive(),
    course_id: z.coerce.number().int().positive(),
    admission_application_id: z.preprocess(value => value === '' || value == null ? undefined : value, z.coerce.number().int().positive().optional()),
    cohort: z.string().max(100).optional(),
    start_date: z.string().optional(),
    expected_end_date: z.string().optional()
  }).safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: 'Invalid enrolment.' });
  const d = parsed.data;
  const duplicate = await pool.query("SELECT id FROM enrolments WHERE student_id=$1 AND course_id=$2 AND status IN ('active','completed') LIMIT 1",[d.student_id,d.course_id]);
  if (duplicate.rowCount) return res.status(409).json({error:'This learner already has an active or completed enrolment for the selected programme.'});
  if (d.admission_application_id) {
    const application = await pool.query('SELECT id,student_id,course_id,status FROM admissions_applications WHERE id=$1',[d.admission_application_id]);
    if (!application.rowCount) return res.status(404).json({error:'The selected admissions application was not found.'});
    const a=application.rows[0];
    if (String(a.student_id)!==String(d.student_id) || String(a.course_id)!==String(d.course_id)) return res.status(409).json({error:'The linked admissions application must belong to the selected learner and programme.'});
    if (!['accepted','enrolled'].includes(a.status)) return res.status(409).json({error:'Only an accepted admissions application can be converted into an enrolment.'});
  }
  const client=await pool.connect();
  let enrolment;
  try {
    await client.query('BEGIN');
    const q = await client.query('INSERT INTO enrolments(student_id,course_id,admission_application_id,cohort,start_date,expected_end_date) VALUES($1,$2,$3,$4,$5,$6) RETURNING *', [d.student_id,d.course_id,d.admission_application_id||null,d.cohort || null,d.start_date || null,d.expected_end_date || null]);
    enrolment=q.rows[0];
    if(d.admission_application_id) await client.query("UPDATE admissions_applications SET status='enrolled',updated_at=NOW() WHERE id=$1",[d.admission_application_id]);
    await client.query('COMMIT');
  } catch(error) {
    await client.query('ROLLBACK');
    throw error;
  } finally { client.release(); }
  await audit(req.user.id, 'enrolment.created', 'enrolment', enrolment.id,{admission_application_id:d.admission_application_id||null});
  res.status(201).json({ enrolment });
}));
app.patch('/api/admin/enrolments/:id', auth, roles('administrator','facilitator'), wrap(async(req,res) => {
  const p=z.object({status:z.enum(['active','completed','withdrawn','deferred']),cohort:z.string().max(100).optional()}).safeParse(req.body);
  if(!p.success)return res.status(400).json({error:'Choose a valid enrolment status.'});
  const q=await pool.query('UPDATE enrolments SET status=$2,cohort=COALESCE($3,cohort) WHERE id=$1 RETURNING *',[req.params.id,p.data.status,p.data.cohort??null]);
  if(!q.rowCount)return res.status(404).json({error:'Enrolment not found.'});
  await audit(req.user.id,'enrolment.updated','enrolment',req.params.id,{status:p.data.status});
  res.json({enrolment:q.rows[0]});
}));
app.get('/api/admin/attendance/sessions/:id/roster', auth, roles('administrator','facilitator'), wrap(async(req,res) => {
  const session=await pool.query('SELECT id,course_id,cohort,session_date,topic FROM attendance_sessions WHERE id=$1',[req.params.id]);
  if(!session.rowCount)return res.status(404).json({error:'Attendance session not found.'});
  const q=await pool.query(`SELECT u.id student_id,u.full_name,sp.student_number,ar.status,ar.notes
    FROM enrolments e JOIN users u ON u.id=e.student_id
    LEFT JOIN student_profiles sp ON sp.user_id=u.id
    LEFT JOIN attendance_records ar ON ar.session_id=$1 AND ar.student_id=u.id
    WHERE e.course_id=$2 AND e.status='active' AND ($3::text IS NULL OR e.cohort=$3)
    ORDER BY u.full_name`,[req.params.id,session.rows[0].course_id,session.rows[0].cohort||null]);
  res.json({session:session.rows[0],roster:q.rows});
}));
app.get('/api/admin/assessments/:id/results', auth, roles('administrator','assessor','facilitator'), wrap(async(req,res) => {
  const assessment=await pool.query('SELECT a.*,c.title course_title FROM assessments a JOIN courses c ON c.id=a.course_id WHERE a.id=$1',[req.params.id]);
  if(!assessment.rowCount)return res.status(404).json({error:'Assessment not found.'});
  const q=await pool.query(`SELECT u.id student_id,u.full_name,sp.student_number,r.mark,r.feedback,r.status result_status
    FROM enrolments e JOIN users u ON u.id=e.student_id
    LEFT JOIN student_profiles sp ON sp.user_id=u.id
    LEFT JOIN assessment_results r ON r.assessment_id=$1 AND r.student_id=u.id
    WHERE e.course_id=$2 AND e.status IN ('active','completed')
    ORDER BY u.full_name`,[req.params.id,assessment.rows[0].course_id]);
  res.json({assessment:assessment.rows[0],results:q.rows});
}));
app.post('/api/admin/certificates', auth, roles('administrator'), wrap(async(req,res) => {
  const p=z.object({
    student_id:z.coerce.number().int().positive(),
    course_id:z.coerce.number().int().positive(),
    result:z.string().max(160).optional(),
    expiry_date:z.string().regex(/^\d{4}-\d{2}-\d{2}$/).optional()
  }).safeParse(req.body);
  if(!p.success)return res.status(400).json({error:'Select a learner and programme and enter a valid expiry date.'});
  const completed=await pool.query("SELECT id FROM enrolments WHERE student_id=$1 AND course_id=$2 AND status='completed' LIMIT 1",[p.data.student_id,p.data.course_id]);
  if(!completed.rowCount)return res.status(409).json({error:'A certificate can only be issued after a completed enrolment is recorded for this learner and programme.'});
  const number=ref('LGS-CERT'),code=crypto.randomBytes(18).toString('hex');
  const q=await pool.query('INSERT INTO certificates(certificate_number,verification_code,student_id,course_id,result,expiry_date) VALUES($1,$2,$3,$4,$5,$6) RETURNING *',
    [number,code,p.data.student_id,p.data.course_id,p.data.result||null,p.data.expiry_date||null]);
  await audit(req.user.id,'certificate.issued','certificate',q.rows[0].id,{student_id:p.data.student_id,course_id:p.data.course_id});
  res.status(201).json({certificate:q.rows[0]});
}));
app.get('/api/admin/certificates', auth, roles('administrator','assessor','facilitator'), wrap(async(req,res) => {
  const q=await pool.query(`SELECT c.*,u.full_name student_name,u.email student_email,sp.student_number,co.title course_title
    FROM certificates c JOIN users u ON u.id=c.student_id JOIN courses co ON co.id=c.course_id
    LEFT JOIN student_profiles sp ON sp.user_id=u.id ORDER BY c.created_at DESC`);
  res.json({certificates:q.rows});
}));
app.patch('/api/admin/certificates/:id', auth, roles('administrator'), wrap(async(req,res) => {
  if(req.body.status!=='revoked')return res.status(400).json({error:'Only certificate revocation is supported here.'});
  const q=await pool.query("UPDATE certificates SET status='revoked' WHERE id=$1 AND status='issued' RETURNING id,certificate_number,status",[req.params.id]);
  if(!q.rowCount)return res.status(404).json({error:'An active certificate was not found.'});
  await audit(req.user.id,'certificate.revoked','certificate',req.params.id);
  res.json({certificate:q.rows[0]});
}));
app.patch('/api/admin/courses/:id', auth, roles('administrator'), wrap(async(req,res) => {
  const p=z.object({is_published:z.boolean().optional(),accreditation_status:z.string().max(100).optional(),accrediting_body:z.string().max(160).optional(),duration:z.string().max(100).optional()}).safeParse(req.body);
  if(!p.success||Object.keys(p.data||{}).length===0)return res.status(400).json({error:'Provide a valid programme update.'});
  const d=p.data;
  const q=await pool.query('UPDATE courses SET is_published=COALESCE($2,is_published),accreditation_status=COALESCE($3,accreditation_status),accrediting_body=COALESCE($4,accrediting_body),duration=COALESCE($5,duration),updated_at=NOW() WHERE id=$1 RETURNING *',[req.params.id,d.is_published??null,d.accreditation_status??null,d.accrediting_body??null,d.duration??null]);
  if(!q.rowCount)return res.status(404).json({error:'Programme not found.'});
  await audit(req.user.id,'course.updated','course',req.params.id,d);
  res.json({course:q.rows[0]});
}));
app.patch('/api/admin/jobs/:id', auth, roles('administrator'), wrap(async(req,res) => {
  const p=z.object({status:z.enum(['draft','published','closed'])}).safeParse(req.body);
  if(!p.success)return res.status(400).json({error:'Choose draft, published or closed.'});
  const q=await pool.query('UPDATE job_opportunities SET status=$2 WHERE id=$1 RETURNING *',[req.params.id,p.data.status]);
  if(!q.rowCount)return res.status(404).json({error:'Job opportunity not found.'});
  await audit(req.user.id,'job.status_changed','job',req.params.id,{status:p.data.status});
  res.json({job:q.rows[0]});
}));
app.get('/api/admin/job-applications', auth, roles('administrator','facilitator'), wrap(async(req,res) => {
  const q=await pool.query(`SELECT ja.*,j.title job_title,j.organisation,u.full_name student_name,u.email student_email,
    sp.student_number FROM job_applications ja JOIN job_opportunities j ON j.id=ja.job_id
    JOIN users u ON u.id=ja.student_id LEFT JOIN student_profiles sp ON sp.user_id=u.id
    ORDER BY ja.created_at DESC`);
  res.json({applications:q.rows});
}));
app.patch('/api/admin/job-applications/:id', auth, roles('administrator','facilitator'), wrap(async(req,res) => {
  const allowed=['submitted','reviewing','shortlisted','interview','offered','declined'];
  if(!allowed.includes(req.body.status))return res.status(400).json({error:'Choose a valid job-application status.'});
  const q=await pool.query('UPDATE job_applications SET status=$2 WHERE id=$1 RETURNING *',[req.params.id,req.body.status]);
  if(!q.rowCount)return res.status(404).json({error:'Job application not found.'});
  await audit(req.user.id,'job_application.reviewed','job_application',req.params.id,{status:req.body.status});
  res.json({application:q.rows[0]});
}));
app.get('/api/admin/employers', auth, roles('administrator'), wrap(async(req,res) => {
  const q=await pool.query(`SELECT u.id,u.full_name,u.email,u.phone,u.is_active,u.created_at,
    ep.organisation,ep.industry,ep.website,ep.contact_person,
    (SELECT COUNT(*)::int FROM job_opportunities j WHERE j.employer_id=u.id) job_count
    FROM users u LEFT JOIN employer_profiles ep ON ep.user_id=u.id
    WHERE u.role='employer' ORDER BY u.created_at DESC`);
  res.json({employers:q.rows});
}));
app.get('/api/admin/modules', auth, roles('administrator','facilitator','assessor'), wrap(async(req,res) => {
  const q=await pool.query('SELECT m.*,c.title course_title FROM learning_modules m JOIN courses c ON c.id=m.course_id ORDER BY c.title,m.sequence_no');
  res.json({modules:q.rows});
}));
app.post('/api/admin/modules', auth, roles('administrator','facilitator'), wrap(async(req,res) => {
  const p=z.object({course_id:z.coerce.number().int().positive(),title:z.string().min(3).max(180),description:z.string().max(1500).optional(),sequence_no:z.coerce.number().int().positive().default(1),learning_material_url:z.string().url().optional()}).safeParse(req.body);
  if(!p.success)return res.status(400).json({error:'Enter a valid course, module title and sequence number.'});
  const d=p.data;
  const q=await pool.query('INSERT INTO learning_modules(course_id,title,description,sequence_no,learning_material_url) VALUES($1,$2,$3,$4,$5) RETURNING *',[d.course_id,d.title,d.description||null,d.sequence_no,d.learning_material_url||null]);
  await audit(req.user.id,'learning_module.created','learning_module',q.rows[0].id);
  res.status(201).json({module:q.rows[0]});
}));
app.patch('/api/admin/modules/:id', auth, roles('administrator','facilitator'), wrap(async(req,res) => {
  const p=z.object({title:z.string().min(3).max(180).optional(),description:z.string().max(1500).optional(),sequence_no:z.coerce.number().int().positive().optional(),learning_material_url:z.string().url().optional()}).safeParse(req.body);
  if(!p.success||Object.keys(p.data||{}).length===0)return res.status(400).json({error:'Provide valid module changes.'});
  const d=p.data;
  const q=await pool.query('UPDATE learning_modules SET title=COALESCE($2,title),description=COALESCE($3,description),sequence_no=COALESCE($4,sequence_no),learning_material_url=COALESCE($5,learning_material_url) WHERE id=$1 RETURNING *',[req.params.id,d.title??null,d.description??null,d.sequence_no??null,d.learning_material_url??null]);
  if(!q.rowCount)return res.status(404).json({error:'Learning module not found.'});
  await audit(req.user.id,'learning_module.updated','learning_module',req.params.id);
  res.json({module:q.rows[0]});
}));
app.get('/api/admin/announcements', auth, roles('administrator'), wrap(async(req,res) => {
  const q=await pool.query('SELECT a.*,u.full_name created_by_name FROM announcements a LEFT JOIN users u ON u.id=a.created_by ORDER BY a.created_at DESC');
  res.json({announcements:q.rows});
}));
app.patch('/api/admin/announcements/:id', auth, roles('administrator'), wrap(async(req,res) => {
  const p=z.object({published:z.boolean().optional(),title:z.string().min(3).max(180).optional(),body:z.string().min(5).max(5000).optional(),audience:z.string().max(60).optional()}).safeParse(req.body);
  if(!p.success||Object.keys(p.data||{}).length===0)return res.status(400).json({error:'Provide valid announcement changes.'});
  const d=p.data;
  const q=await pool.query('UPDATE announcements SET published=COALESCE($2,published),title=COALESCE($3,title),body=COALESCE($4,body),audience=COALESCE($5,audience) WHERE id=$1 RETURNING *',[req.params.id,d.published??null,d.title??null,d.body??null,d.audience??null]);
  if(!q.rowCount)return res.status(404).json({error:'Announcement not found.'});
  await audit(req.user.id,'announcement.updated','announcement',req.params.id,d);
  res.json({announcement:q.rows[0]});
}));
app.get('/api/admin/module-progress', auth, roles('administrator','facilitator','assessor'), wrap(async(req,res) => {
  const q=await pool.query(`SELECT mp.id,mp.status,mp.completed_at,u.full_name student_name,u.email student_email,
    sp.student_number,m.title module_title,m.sequence_no,c.title course_title
    FROM module_progress mp JOIN users u ON u.id=mp.student_id
    JOIN learning_modules m ON m.id=mp.module_id JOIN courses c ON c.id=m.course_id
    LEFT JOIN student_profiles sp ON sp.user_id=u.id ORDER BY c.title,u.full_name,m.sequence_no`);
  res.json({progress:q.rows});
}));
app.get('/api/admin/audit-logs', auth, roles('administrator'), wrap(async(req,res) => {
  const limit=Math.min(300,Math.max(1,Number.parseInt(req.query.limit,10)||100));
  const q=await pool.query('SELECT l.id,l.action,l.entity_type,l.entity_id,l.metadata,l.created_at,u.full_name actor_name,u.email actor_email FROM audit_logs l LEFT JOIN users u ON u.id=l.actor_id ORDER BY l.created_at DESC LIMIT $1',[limit]);
  res.json({logs:q.rows});
}));

app.get('/api/careers/markets', rateLimit({ windowMs: 5 * 60 * 1000, limit: 40, standardHeaders: true, legacyHeaders: false }), async (req,res) => {
  let configuredBase = String(process.env.MAKWANDE_CAREERS_API_URL || '').trim();
  while (configuredBase.endsWith('/')) configuredBase = configuredBase.slice(0, -1);
  if (!configuredBase) return res.status(503).json({ error: 'Makwande Careers job feed is not configured yet.' });
  try {
    const base = configuredBase.endsWith('/api') ? configuredBase : configuredBase + '/api';
    const response = await fetch(new URL(base + '/external-jobs/markets'), {
      headers: { Accept: 'application/json', 'User-Agent': 'LitholiGlobalSparkCentre/1.0 (Makwande Careers integration)' },
      signal: AbortSignal.timeout(15000)
    });
    const payload = await response.json().catch(() => ({}));
    if (!response.ok) return res.status(502).json({ error: 'Makwande Careers market directory is unavailable.' });
    res.set('Cache-Control', 'public, max-age=3600, stale-while-revalidate=86400');
    return res.json(payload);
  } catch (error) {
    console.error('Makwande Careers market directory request failed:', error.name || 'Error');
    return res.status(502).json({ error: 'Unable to load supported countries from Makwande Careers.' });
  }
});
app.get('/api/careers/jobs', rateLimit({ windowMs: 5 * 60 * 1000, limit: 40, standardHeaders: true, legacyHeaders: false }), async (req,res) => {
  let configuredBase = String(process.env.MAKWANDE_CAREERS_API_URL || '').trim();
  while (configuredBase.endsWith('/')) configuredBase = configuredBase.slice(0, -1);
  if (!configuredBase) return res.status(503).json({ error: 'Makwande Careers job feed is not configured yet.' });
  let upstream;
  try {
    const base = configuredBase.endsWith('/api') ? configuredBase : configuredBase + '/api';
    upstream = new URL(base + '/external-jobs');
    for (const key of ['search','country','location','workplace','sector','level','category','professional_sector','fast','page','limit']) {
      if (req.query[key] != null) upstream.searchParams.set(key, String(req.query[key]).slice(0, 160));
    }
    upstream.searchParams.set('fast', 'true');
    upstream.searchParams.set('limit', String(Math.min(500, Math.max(1, Number.parseInt(req.query.limit,10) || 500))));
    const response = await fetch(upstream, {
      headers: { Accept: 'application/json', 'User-Agent': 'LitholiGlobalSparkCentre/1.0 (Makwande Careers integration)' },
      signal: AbortSignal.timeout(25000)
    });
    const payload = await response.json().catch(() => ({}));
    if (!response.ok) return res.status(502).json({ error: 'Makwande Careers job service returned an unavailable response.' });
    res.set('Cache-Control', 'public, max-age=60, stale-while-revalidate=120');
    return res.json({
      jobs: Array.isArray(payload.jobs) ? payload.jobs : [],
      count: Number(payload.count || 0),
      selected_country: 'za',
      selected_country_name: 'South Africa',
      configured_sources: Array.isArray(payload.configured_sources) ? payload.configured_sources : [],
      partner_sources: Array.isArray(payload.partner_sources) ? payload.partner_sources : [],
      unavailable_sources: Array.isArray(payload.unavailable_sources) ? payload.unavailable_sources : [],
      job_categories: Array.isArray(payload.job_categories) ? payload.job_categories : [],
      capacity: Number(payload.capacity || 500),
      page: Number(payload.page || 1),
      source: 'Makwande Careers'
    });
  } catch (error) {
    console.error('Makwande Careers job feed request failed:', error.name || 'Error');
    return res.status(502).json({ error: 'The Makwande Careers job feed is temporarily unavailable. Please try again shortly.' });
  }
});
app.use((req,res)=>res.status(404).json({error:'API endpoint not found.'}));
app.use((error,req,res,next)=>{
  console.error(error);
  if(res.headersSent)return next(error);
  res.status(500).json({error:'An unexpected server error occurred.'});
});
(async()=>{
  try {
pool.query(`
  CREATE TABLE IF NOT EXISTS registration_fee_settings (
    id SMALLINT PRIMARY KEY DEFAULT 1 CHECK (id=1),
    amount NUMERIC(12,2) NOT NULL DEFAULT 1500 CHECK (amount >= 0),
    currency TEXT NOT NULL DEFAULT 'ZAR',
    updated_by BIGINT REFERENCES users(id),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
  );
  INSERT INTO registration_fee_settings(id,amount) VALUES(1,1500) ON CONFLICT(id) DO NOTHING;
  UPDATE registration_fee_settings SET amount=1500 WHERE id=1 AND amount=0;
  CREATE TABLE IF NOT EXISTS registration_records (
    id BIGSERIAL PRIMARY KEY,
    admission_application_id BIGINT NOT NULL UNIQUE REFERENCES admissions_applications(id) ON DELETE RESTRICT,
    student_id BIGINT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    registration_reference TEXT NOT NULL UNIQUE,
    invoice_number TEXT NOT NULL UNIQUE,
    fee_amount NUMERIC(12,2) NOT NULL CHECK(fee_amount >= 0),
    payment_status TEXT NOT NULL DEFAULT 'pending' CHECK(payment_status IN ('pending','paid')),
    registration_status TEXT NOT NULL DEFAULT 'awaiting_payment' CHECK(registration_status IN ('awaiting_payment','registered')),
    academic_year INTEGER NOT NULL,
    cohort TEXT,
    registered_at TIMESTAMPTZ,
    verified_by BIGINT REFERENCES users(id),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
  );
  CREATE TABLE IF NOT EXISTS student_number_sequence (
    academic_year INTEGER PRIMARY KEY,
    last_value BIGINT NOT NULL DEFAULT 0
  );
`).catch(error => { console.error('Registration workflow database initialisation failed:', error); process.exit(1); });

    await pool.query('SELECT 1');
    const securityCategory = await pool.query(
      "INSERT INTO course_categories(name,description) VALUES($1,$2) ON CONFLICT(name) DO UPDATE SET description=EXCLUDED.description RETURNING id",
      ['Safety and Compliance','Occupational health, emergency, security-services and environmental awareness']
    );
    await pool.query(
      "INSERT INTO courses(code,title,category_id,description,outcomes,entry_requirements,duration,delivery_modes,indicative_fee,accreditation_status,accrediting_body,is_published) VALUES($1,$2,$3,$4,$5,$6,$7,ARRAY['Contact','Practical'],NULL,$8,NULL,TRUE) ON CONFLICT(code) DO UPDATE SET title=EXCLUDED.title,category_id=EXCLUDED.category_id,description=EXCLUDED.description,outcomes=EXCLUDED.outcomes,entry_requirements=EXCLUDED.entry_requirements,duration=EXCLUDED.duration,delivery_modes=EXCLUDED.delivery_modes,accreditation_status=EXCLUDED.accreditation_status,is_published=TRUE,updated_at=NOW()",
      ['SAF-SEC-041','Security Services and Guarding Fundamentals',securityCategory.rows[0].id,
       'Introductory awareness of the security-services sector, professional conduct, access-control principles, communication, observation, incident reporting, emergency preparedness and compliance responsibilities. This foundational programme does not confer a PSIRA grade, registration or professional authorisation.',
       ['Security-sector roles and responsibilities','Professional conduct, ethics and customer service','Access-control principles and visitor management awareness','Observation, communication and incident-recording awareness','Emergency preparedness and reporting responsibilities','PSIRA and sector-compliance awareness'],
       'Open access','2 weeks','Non-accredited introductory awareness programme']
    );
    app.listen(PORT,'0.0.0.0',()=>console.log('Litholi API listening on '+PORT));
  } catch(error) { console.error('API startup failed:',error); process.exit(1); }
})();    await pool.query('SELECT 1');
    const securityCategory = await pool.query(
      "INSERT INTO course_categories(name,description) VALUES($1,$2) ON CONFLICT(name) DO UPDATE SET description=EXCLUDED.description RETURNING id",
      ['Safety and Compliance','Occupational health, emergency, security-services and environmental awareness']
    );
    await pool.query(
      "INSERT INTO courses(code,title,category_id,description,outcomes,entry_requirements,duration,delivery_modes,indicative_fee,accreditation_status,accrediting_body,is_published) VALUES($1,$2,$3,$4,$5,$6,$7,ARRAY['Contact','Practical'],NULL,$8,NULL,TRUE) ON CONFLICT(code) DO UPDATE SET title=EXCLUDED.title,category_id=EXCLUDED.category_id,description=EXCLUDED.description,outcomes=EXCLUDED.outcomes,entry_requirements=EXCLUDED.entry_requirements,duration=EXCLUDED.duration,delivery_modes=EXCLUDED.delivery_modes,accreditation_status=EXCLUDED.accreditation_status,is_published=TRUE,updated_at=NOW()",
      ['SAF-SEC-041','Security Services and Guarding Fundamentals',securityCategory.rows[0].id,
       'Introductory awareness of the security-services sector, professional conduct, access-control principles, communication, observation, incident reporting, emergency preparedness and compliance responsibilities. This foundational programme does not confer a PSIRA grade, registration or professional authorisation.',
       ['Security-sector roles and responsibilities','Professional conduct, ethics and customer service','Access-control principles and visitor management awareness','Observation, communication and incident-recording awareness','Emergency preparedness and reporting responsibilities','PSIRA and sector-compliance awareness'],
       'Open access','2 weeks','Non-accredited introductory awareness programme']
    );
    app.listen(PORT,'0.0.0.0',()=>console.log('Litholi API listening on '+PORT));
  } catch(error) { console.error('API startup failed:',error); process.exit(1); }
})();    await pool.query('SELECT 1');
    const securityCategory = await pool.query(
      "INSERT INTO course_categories(name,description) VALUES($1,$2) ON CONFLICT(name) DO UPDATE SET description=EXCLUDED.description RETURNING id",
      ['Safety and Compliance','Occupational health, emergency, security-services and environmental awareness']
    );
    await pool.query(
      "INSERT INTO courses(code,title,category_id,description,outcomes,entry_requirements,duration,delivery_modes,indicative_fee,accreditation_status,accrediting_body,is_published) VALUES($1,$2,$3,$4,$5,$6,$7,ARRAY['Contact','Practical'],NULL,$8,NULL,TRUE) ON CONFLICT(code) DO UPDATE SET title=EXCLUDED.title,category_id=EXCLUDED.category_id,description=EXCLUDED.description,outcomes=EXCLUDED.outcomes,entry_requirements=EXCLUDED.entry_requirements,duration=EXCLUDED.duration,delivery_modes=EXCLUDED.delivery_modes,accreditation_status=EXCLUDED.accreditation_status,is_published=TRUE,updated_at=NOW()",
      ['SAF-SEC-041','Security Services and Guarding Fundamentals',securityCategory.rows[0].id,
       'Introductory awareness of the security-services sector, professional conduct, access-control principles, communication, observation, incident reporting, emergency preparedness and compliance responsibilities. This foundational programme does not confer a PSIRA grade, registration or professional authorisation.',
       ['Security-sector roles and responsibilities','Professional conduct, ethics and customer service','Access-control principles and visitor management awareness','Observation, communication and incident-recording awareness','Emergency preparedness and reporting responsibilities','PSIRA and sector-compliance awareness'],
       'Open access','2 weeks','Non-accredited introductory awareness programme']
    );
    app.listen(PORT,'0.0.0.0',()=>console.log('Litholi API listening on '+PORT));
  } catch(error) { console.error('API startup failed:',error); process.exit(1); }
})();    await pool.query('SELECT 1');
    const securityCategory = await pool.query(
      "INSERT INTO course_categories(name,description) VALUES($1,$2) ON CONFLICT(name) DO UPDATE SET description=EXCLUDED.description RETURNING id",
      ['Safety and Compliance','Occupational health, emergency, security-services and environmental awareness']
    );
    await pool.query(
      "INSERT INTO courses(code,title,category_id,description,outcomes,entry_requirements,duration,delivery_modes,indicative_fee,accreditation_status,accrediting_body,is_published) VALUES($1,$2,$3,$4,$5,$6,$7,ARRAY['Contact','Practical'],NULL,$8,NULL,TRUE) ON CONFLICT(code) DO UPDATE SET title=EXCLUDED.title,category_id=EXCLUDED.category_id,description=EXCLUDED.description,outcomes=EXCLUDED.outcomes,entry_requirements=EXCLUDED.entry_requirements,duration=EXCLUDED.duration,delivery_modes=EXCLUDED.delivery_modes,accreditation_status=EXCLUDED.accreditation_status,is_published=TRUE,updated_at=NOW()",
      ['SAF-SEC-041','Security Services and Guarding Fundamentals',securityCategory.rows[0].id,
       'Introductory awareness of the security-services sector, professional conduct, access-control principles, communication, observation, incident reporting, emergency preparedness and compliance responsibilities. This foundational programme does not confer a PSIRA grade, registration or professional authorisation.',
       ['Security-sector roles and responsibilities','Professional conduct, ethics and customer service','Access-control principles and visitor management awareness','Observation, communication and incident-recording awareness','Emergency preparedness and reporting responsibilities','PSIRA and sector-compliance awareness'],
       'Open access','2 weeks','Non-accredited introductory awareness programme']
    );
    app.listen(PORT,'0.0.0.0',()=>console.log('Litholi API listening on '+PORT));
  } catch(error) { console.error('API startup failed:',error); process.exit(1); }
})();
