require('dotenv').config();
const { Pool } = require('pg');
const bcrypt = require('bcryptjs');
const crypto = require('crypto');
const pool = new Pool({ connectionString: process.env.DATABASE_URL, ssl: process.env.DB_SSL === 'true' ? { rejectUnauthorized: false } : undefined });

const categories = [
  ['Digital Skills','Digital literacy and workplace technology'],
  ['Engineering and Manufacturing','Chemical, mechanical, electrical and production foundations'],
  ['Construction and Trades','Construction and artisan trade foundations'],
  ['Safety and Compliance','Occupational health, emergency and environmental awareness'],
  ['Agriculture','Crop, poultry, livestock and agribusiness'],
  ['Textiles and Creative Skills','Sewing, garment construction and embroidery'],
  ['Business and Administration','Entrepreneurship, administration and financial literacy'],
  ['Career Development','Employability, professional branding and job readiness'],
  ['Hospitality and Services','Hospitality, housekeeping and food hygiene awareness']
];
const courses = [
['DIG-COMP-001','Computer Practice Fundamentals','Digital Skills','Computer hardware and operating systems, typing, file management, internet research and safe digital working',['Computer components','Operating systems','File and folder management','Internet and cyber-safety'],'Basic literacy','2 weeks'],
['DIG-OFF-002','Professional Document Production','Digital Skills','Create, format and manage professional documents, reports, forms and correspondence.',['Word processing','Templates and styles','Tables and page layout','Mail merge'],'Basic computer use','2 weeks'],
['DIG-EXC-003','Spreadsheet Preparation and Analysis','Digital Skills','Build spreadsheets, use formulas, format data, create charts and prepare basic reports.',['Spreadsheet formulas','Data formatting','Charts','Data validation'],'Basic computer use','2 weeks'],
['DIG-PRES-004','Presentation Development','Digital Skills','Develop structured presentations using visual hierarchy, charts and presenter tools.',['Slide design','Visual communication','Charts and diagrams','Presentation delivery'],'Basic computer use','2 weeks'],
['DIG-EMAIL-005','Professional Email and Calendar Management','Digital Skills','Use professional email, calendars, meetings and digital collaboration tools.',['Email etiquette','Calendar scheduling','Virtual meetings','File sharing'],'Basic computer use','1 week'],
['DIG-IT-006','IT Support and Basic Troubleshooting','Digital Skills','Understand everyday device, connectivity, printer and software troubleshooting.',['Device setup','Connectivity','Printer support','Basic troubleshooting'],'Basic computer use','2 weeks'],
['DIG-CYBER-007','Cyber-safety and Digital Citizenship','Digital Skills','Recognise common online risks and practise responsible, secure digital behaviour.',['Password hygiene','Phishing awareness','Privacy','Responsible online conduct'],'Open access','1 week'],
['ENG-CHEM-008','Chemical Manufacturing Fundamentals','Engineering and Manufacturing','Introduction to chemical processes, raw materials, formulation, batch records and manufacturing quality.',['Process awareness','Raw material handling','Batch documentation','Quality checks'],'Science literacy recommended','2 weeks'],
['ENG-DET-009','Detergent Formulation and Production','Engineering and Manufacturing','Introductory detergent production theory, formulation records, quality control and safe handling.',['Product categories','Formulation principles','Batch records','Quality control'],'Basic chemical awareness','2 weeks'],
['ENG-PROC-010','Process Operations Fundamentals','Engineering and Manufacturing','Introduction to process flow, equipment, operating procedures and production documentation.',['Process diagrams','Operating procedures','Process monitoring','Production records'],'Matric or equivalent recommended','2 weeks'],
['ENG-QC-011','Quality Control and Laboratory Practice','Engineering and Manufacturing','Sampling, measurements, laboratory records, non-conformance and quality systems awareness.',['Sampling principles','Measurements','Laboratory records','Quality checks'],'Science literacy recommended','2 weeks'],
['ENG-MECH-012','Mechanical Engineering Fundamentals','Engineering and Manufacturing','Introduction to mechanical systems, maintenance principles, drawings and workshop practice.',['Mechanical components','Maintenance awareness','Technical drawings','Workshop safety'],'Open access','2 weeks'],
['ENG-ELEC-013','Electrical Engineering Fundamentals','Engineering and Manufacturing','Foundational electrical concepts, components, safe work awareness and basic measurement theory.',['Electrical principles','Components','Measurement awareness','Safety principles'],'Open access','2 weeks'],
['CON-BRICK-014','Bricklaying and Masonry Fundamentals','Construction and Trades','Introduction to masonry materials, setting out, mortar, blockwork and quality checks.',['Materials','Setting out','Blockwork principles','Workplace safety'],'Open access','2 weeks'],
['CON-PLUMB-015','Plumbing Fundamentals','Construction and Trades','Introduction to water supply, drainage systems, plumbing components and maintenance awareness.',['Pipe systems','Fittings','Water supply','Drainage principles'],'Open access','2 weeks'],
['CON-WELD-016','Welding Fundamentals','Construction and Trades','Introduction to welding processes, material identification, workshop preparation and safety.',['Welding process overview','Materials','Joint preparation','Safety awareness'],'Open access','2 weeks'],
['CON-CARP-017','Carpentry and Joinery Fundamentals','Construction and Trades','Introduction to tools, materials, measurement, joints and construction practice.',['Materials','Measuring and marking','Joints','Workshop safety'],'Open access','2 weeks'],
['CON-PAINT-018','Painting and Surface Preparation','Construction and Trades','Surface assessment, preparation, coatings, application principles and quality inspection.',['Surface preparation','Coating types','Application principles','Finishing quality'],'Open access','1 week'],
['CON-SITE-019','Construction Site Practice','Construction and Trades','Site organisation, communication, housekeeping, materials control and safe work practices.',['Site roles','Housekeeping','Materials control','Site communication'],'Open access','1 week'],
['SAF-OHS-020','Occupational Health and Safety Awareness','Safety and Compliance','Foundational workplace health and safety principles, responsibilities and incident prevention.',['OHS principles','Workplace responsibilities','Hazard awareness','Incident reporting'],'Open access','2 weeks'],
['SAF-RISK-021','Hazard Identification and Risk Assessment','Safety and Compliance','Identify hazards, assess risk and document proportionate workplace controls.',['Hazard identification','Risk rating','Control hierarchy','Risk records'],'OHS awareness recommended','2 weeks'],
['SAF-FIRE-022','Fire Safety and Emergency Preparedness','Safety and Compliance','Fire prevention, emergency roles, evacuation awareness and preparedness planning.',['Fire prevention','Emergency procedures','Evacuation awareness','Emergency communication'],'Open access','1 week'],
['SAF-ENV-023','Environmental Awareness and Waste Management','Safety and Compliance','Environmental responsibilities, waste segregation, pollution prevention and housekeeping.',['Waste streams','Segregation','Pollution prevention','Environmental records'],'Open access','1 week'],
['SAF-INC-024','Incident Reporting and Investigation Awareness','Safety and Compliance','Document incidents, gather facts and understand corrective and preventive action.',['Incident records','Evidence preservation','Contributing factors','Corrective actions'],'OHS awareness recommended','1 week'],
['SAF-SEC-041','Security Services and Guarding Fundamentals','Safety and Compliance','Introductory awareness of the security-services sector, professional conduct, access-control principles, communication, observation, incident reporting, emergency preparedness and compliance responsibilities. This foundational programme does not confer a PSIRA grade, registration or professional authorisation.',['Security-sector roles and responsibilities','Professional conduct, ethics and customer service','Access-control principles and visitor management awareness','Observation, communication and incident-recording awareness','Emergency preparedness and reporting responsibilities','PSIRA and sector-compliance awareness'],'Open access','2 weeks'],
['AGR-CROP-025','Crop Production Fundamentals','Agriculture','Soil, crop selection, planting, irrigation, crop care and harvesting principles.',['Soil preparation','Crop planning','Irrigation awareness','Harvest handling'],'Open access','2 weeks'],
['AGR-POUL-026','Poultry Production Fundamentals','Agriculture','Introduction to poultry housing, flock management, biosecurity, feeding and recordkeeping.',['Housing','Biosecurity','Feeding principles','Production records'],'Open access','2 weeks'],
['AGR-LIVE-027','Livestock Production Fundamentals','Agriculture','Introduction to animal husbandry, welfare, feeding, housing and farm records.',['Animal welfare','Housing','Feeding','Farm records'],'Open access','2 weeks'],
['AGR-AGRI-028','Agribusiness and Farm Entrepreneurship','Agriculture','Explore farm planning, costing, markets, customer needs and enterprise records.',['Business planning','Costing','Market research','Recordkeeping'],'Open access','2 weeks'],
['TEX-SEW-029','Sewing and Garment Construction','Textiles and Creative Skills','Introduction to machine operation, fabric handling, patterns, seams and garment finishing.',['Fabric knowledge','Machine basics','Pattern principles','Garment finishing'],'Open access','2 weeks'],
['TEX-EMB-030','Embroidery and Textile Decoration','Textiles and Creative Skills','Introduction to embroidery design, machine preparation, stitches and textile finishing.',['Design preparation','Stitch types','Machine awareness','Finishing'],'Open access','2 weeks'],
['TEX-PATT-031','Pattern Making and Design','Textiles and Creative Skills','Understand measurements, pattern drafting principles, garment fit and design development.',['Measurements','Pattern symbols','Drafting principles','Fit awareness'],'Basic sewing recommended','2 weeks'],
['BUS-ENT-032','Entrepreneurship and Small Business Management','Business and Administration','Develop business ideas, understand customers, basic operations, costing and planning.',['Business models','Customer research','Basic costing','Business planning'],'Open access','2 weeks'],
['BUS-ADMIN-033','Office Administration and Records Management','Business and Administration','Manage office workflows, correspondence, records, schedules and professional administration.',['Office workflow','Records management','Correspondence','Scheduling'],'Open access','2 weeks'],
['BUS-CUST-034','Customer Service and Professional Communication','Business and Administration','Build customer service, communication, complaint handling and workplace professionalism.',['Communication','Customer needs','Complaint handling','Professional conduct'],'Open access','1 week'],
['BUS-FIN-035','Basic Bookkeeping and Financial Literacy','Business and Administration','Understand basic financial records, cash flow, budgeting and bookkeeping principles.',['Income and expenses','Cashbook','Budgeting','Financial records'],'Basic numeracy','2 weeks'],
['CAR-CV-036','CV Development and Job Search Readiness','Career Development','Prepare a clear CV, understand job adverts and organise an effective job search.',['CV structure','Application documents','Job advert analysis','Job search planning'],'Open access','1 week'],
['CAR-LINK-037','LinkedIn and Professional Digital Branding','Career Development','Build a professional online profile, communicate experience and develop networking habits.',['Profile sections','Professional summary','Networking','Digital reputation'],'Open access','1 week'],
['CAR-INT-038','Interview Preparation and Workplace Readiness','Career Development','Prepare for interviews, communicate examples and understand workplace expectations.',['Interview research','Structured answers','Professional communication','Workplace conduct'],'Open access','1 week'],
['HOS-HYG-039','Hospitality, Housekeeping and Hygiene','Hospitality and Services','Introduction to hospitality standards, cleaning schedules, service quality and hygiene.',['Housekeeping','Cleaning schedules','Hygiene','Guest service'],'Open access','2 weeks'],
['HOS-FOOD-040','Food Handling and Hygiene Awareness','Hospitality and Services','Understand safe food handling principles, personal hygiene and contamination prevention.',['Personal hygiene','Food contamination','Storage awareness','Cleaning'],'Open access','1 week']
];

(async () => {
  try {
    const fs = require('fs');
    const path = require('path');
    const schema = fs.readFileSync(path.join(__dirname, 'schema.sql'), 'utf8');
    await pool.query(schema);
    for (const [name, description] of categories) {
      await pool.query('INSERT INTO course_categories(name,description) VALUES($1,$2) ON CONFLICT(name) DO UPDATE SET description=EXCLUDED.description', [name, description]);
    }
    for (const c of courses) {
      const cat = await pool.query('SELECT id FROM course_categories WHERE name=$1', [c[2]]);
      await pool.query("INSERT INTO courses(code,title,category_id,description,outcomes,entry_requirements,duration,delivery_modes,is_published) VALUES($1,$2,$3,$4,$5,$6,$7,ARRAY['Contact','Practical'],TRUE) ON CONFLICT(code) DO UPDATE SET title=EXCLUDED.title,category_id=EXCLUDED.category_id,description=EXCLUDED.description,outcomes=EXCLUDED.outcomes,entry_requirements=EXCLUDED.entry_requirements,duration=EXCLUDED.duration", [c[0], c[1], cat.rows[0].id, c[3], c[4], c[5], c[6]]);
    }
    if (process.env.ADMIN_EMAIL && process.env.ADMIN_PASSWORD) {
      const email = process.env.ADMIN_EMAIL.toLowerCase().trim();
      const existing = await pool.query('SELECT id FROM users WHERE email=$1', [email]);
      if (!existing.rowCount) {
        const hash = await bcrypt.hash(process.env.ADMIN_PASSWORD, 12);
        const user = await pool.query("INSERT INTO users(full_name,email,password_hash,role) VALUES('Litholi Administrator',$1,$2,'administrator') RETURNING id", [email, hash]);
        await pool.query('INSERT INTO student_profiles(user_id) VALUES($1) ON CONFLICT DO NOTHING', [user.rows[0].id]);
      }
    }
    console.log('Litholi database schema and 41-course catalogue are ready.');
  } catch (error) {
    console.error('Database initialisation failed:', error);
    process.exitCode = 1;
  } finally {
    await pool.end();
  }
})();
