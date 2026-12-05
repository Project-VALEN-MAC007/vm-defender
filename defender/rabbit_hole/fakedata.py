"""Reference lists for Rabbit Hole fake data.

Everything here is invented or generic public knowledge (common Thai given
names and surnames, province/district/postcode triples, bank names). No row of
any real dataset is copied. Thai and romanised spellings are kept as pairs so a
record shows the same person in both scripts, as real HR and patient systems do.
"""
from __future__ import annotations

# (Thai, romanised, gender)
FIRST_NAMES = [
    ("สมชาย", "Somchai", "M"), ("วิชัย", "Wichai", "M"), ("อนันต์", "Anan", "M"),
    ("กิตติพงษ์", "Kittipong", "M"), ("ธนากร", "Thanakorn", "M"), ("ชัยวัฒน์", "Chaiwat", "M"),
    ("ประเสริฐ", "Prasert", "M"), ("ณรงค์", "Narong", "M"), ("ธีรภัทร", "Teerapat", "M"),
    ("ศักดา", "Sakda", "M"), ("พงศักดิ์", "Pongsak", "M"), ("เอกชัย", "Ekkachai", "M"),
    ("ณัฐพล", "Natthaphon", "M"), ("ภูมิพัฒน์", "Phumiphat", "M"), ("ศุภชัย", "Supachai", "M"),
    ("วรวุฒิ", "Worawut", "M"), ("อภิสิทธิ์", "Aphisit", "M"), ("ปิยะพงษ์", "Piyapong", "M"),
    ("จักรพันธ์", "Jakkaphan", "M"), ("ธนวัฒน์", "Thanawat", "M"), ("สุรเชษฐ์", "Surachet", "M"),
    ("กฤษดา", "Kritsada", "M"), ("พีรพล", "Peerapol", "M"), ("ธนพล", "Thanapon", "M"),
    ("วีระ", "Weera", "M"), ("อดิศักดิ์", "Adisak", "M"), ("ณัฐวุฒิ", "Nattawut", "M"),
    ("ภาณุ", "Panu", "M"), ("เกียรติศักดิ์", "Kiattisak", "M"), ("ปกรณ์", "Pakorn", "M"),
    ("สุดา", "Suda", "F"), ("พิมพ์ชนก", "Pimchanok", "F"), ("ณัฐยา", "Nattaya", "F"),
    ("พลอย", "Ploy", "F"), ("ศิริพร", "Siriporn", "F"), ("กนกวรรณ", "Kanokwan", "F"),
    ("อริสา", "Arisa", "F"), ("จิราพร", "Jiraporn", "F"), ("มาลี", "Malee", "F"),
    ("วนิดา", "Wanida", "F"), ("รัตนา", "Rattana", "F"), ("ดวงใจ", "Duangjai", "F"),
    ("สุภาพร", "Supaporn", "F"), ("ปิยะนุช", "Piyanuch", "F"), ("กมลชนก", "Kamonchanok", "F"),
    ("ชุติมา", "Chutima", "F"), ("อรอุมา", "Onuma", "F"), ("วิไลวรรณ", "Wilaiwan", "F"),
    ("ณัฐธิดา", "Nattida", "F"), ("ปวีณา", "Paweena", "F"), ("ธิดารัตน์", "Thidarat", "F"),
    ("เบญจวรรณ", "Benjawan", "F"), ("อัญชลี", "Anchalee", "F"), ("ศศิธร", "Sasithorn", "F"),
    ("ปาริชาติ", "Parichat", "F"), ("นันทนา", "Nanthana", "F"), ("พัชราภรณ์", "Patcharaporn", "F"),
    ("ขวัญใจ", "Kwanjai", "F"), ("ญาณิศา", "Yanisa", "F"), ("รุ่งนภา", "Rungnapa", "F"),
]

LAST_NAMES = [
    ("ศรีสุข", "Srisuk"), ("วงศ์สา", "Wongsa"), ("ชัยพร", "Chaiyaporn"), ("ทองดี", "Thongdee"),
    ("แก้วมณี", "Kaewmanee"), ("บุญมี", "Boonmee"), ("รัตนกุล", "Rattanakul"),
    ("สุวรรณรัตน์", "Suwannarat"), ("พรหมมา", "Phromma"), ("ใจดี", "Jaidee"), ("แซ่ตั้ง", "Saetang"),
    ("อินทศร", "Inthasorn"), ("กองแก้ว", "Kongkaew"), ("ปัญญาศิริ", "Panyasiri"),
    ("สมบูรณ์", "Somboon"), ("มีสุข", "Meesuk"), ("จันทร์เพ็ญ", "Chanpen"), ("ศรีวงศ์", "Sriwong"),
    ("เพชรรัตน์", "Phetcharat"), ("นาคสวัสดิ์", "Naksawat"), ("ลิ้มเจริญ", "Limcharoen"),
    ("ตั้งตระกูล", "Tangtrakul"), ("วัฒนชัย", "Wattanachai"), ("บุญประเสริฐ", "Boonprasert"),
    ("สุขสวัสดิ์", "Suksawat"), ("เจริญผล", "Charoenphon"), ("อุดมสุข", "Udomsuk"),
    ("คงเจริญ", "Kongcharoen"), ("ศรีประเสริฐ", "Sriprasert"), ("หอมจันทร์", "Homchan"),
    ("ปานทอง", "Panthong"), ("เกษมสุข", "Kasemsuk"), ("ชัยมงคล", "Chaimongkol"),
    ("วงศ์ใหญ่", "Wongyai"), ("รุ่งเรือง", "Rungruang"), ("สิทธิชัย", "Sittichai"),
    ("แซ่ลิ้ม", "Saelim"), ("พึ่งทอง", "Phungthong"), ("ศรีอ่อน", "Sri-on"), ("ทองสุข", "Thongsuk"),
]

# Expat staff and customers (about one record in twenty).
FOREIGN_NAMES = [
    ("จอห์น", "John", "สมิธ", "Smith", "M"), ("ฮิโรชิ", "Hiroshi", "ทานากะ", "Tanaka", "M"),
    ("เวย", "Wei", "หลี่", "Li", "M"), ("เอมิลี่", "Emily", "คลาร์ก", "Clark", "F"),
    ("ยูกิ", "Yuki", "ซาโตะ", "Sato", "F"), ("มินจุน", "Minjun", "คิม", "Kim", "M"),
    ("ลินห์", "Linh", "เหงียน", "Nguyen", "F"), ("ราเจช", "Rajesh", "กุมาร", "Kumar", "M"),
]

# (province TH, province EN, district TH, subdistrict TH, postcode). Bangkok uses เขต/แขวง.
ADDRESSES = [
    ("กรุงเทพมหานคร", "Bangkok", "บางกะปิ", "คลองจั่น", "10240"),
    ("กรุงเทพมหานคร", "Bangkok", "จตุจักร", "ลาดยาว", "10900"),
    ("กรุงเทพมหานคร", "Bangkok", "ห้วยขวาง", "ห้วยขวาง", "10310"),
    ("กรุงเทพมหานคร", "Bangkok", "บางนา", "บางนา", "10260"),
    ("กรุงเทพมหานคร", "Bangkok", "สาทร", "ยานนาวา", "10120"),
    ("กรุงเทพมหานคร", "Bangkok", "ลาดพร้าว", "ลาดพร้าว", "10230"),
    ("กรุงเทพมหานคร", "Bangkok", "บางเขน", "อนุสาวรีย์", "10220"),
    ("กรุงเทพมหานคร", "Bangkok", "ประเวศ", "หนองบอน", "10250"),
    ("นนทบุรี", "Nonthaburi", "เมืองนนทบุรี", "บางกระสอ", "11000"),
    ("นนทบุรี", "Nonthaburi", "ปากเกร็ด", "บางตลาด", "11120"),
    ("ปทุมธานี", "Pathum Thani", "คลองหลวง", "คลองหนึ่ง", "12120"),
    ("สมุทรปราการ", "Samut Prakan", "บางพลี", "บางพลีใหญ่", "10540"),
    ("เชียงใหม่", "Chiang Mai", "เมืองเชียงใหม่", "สุเทพ", "50200"),
    ("ขอนแก่น", "Khon Kaen", "เมืองขอนแก่น", "ในเมือง", "40000"),
    ("ชลบุรี", "Chon Buri", "ศรีราชา", "สุรศักดิ์", "20110"),
    ("ชลบุรี", "Chon Buri", "บางละมุง", "หนองปรือ", "20150"),
    ("นครราชสีมา", "Nakhon Ratchasima", "เมืองนครราชสีมา", "ในเมือง", "30000"),
    ("สงขลา", "Songkhla", "หาดใหญ่", "หาดใหญ่", "90110"),
    ("ภูเก็ต", "Phuket", "เมืองภูเก็ต", "ตลาดใหญ่", "83000"),
    ("ระยอง", "Rayong", "เมืองระยอง", "เนินพระ", "21000"),
    ("พระนครศรีอยุธยา", "Phra Nakhon Si Ayutthaya", "บางปะอิน", "คลองจิก", "13160"),
    ("อุดรธานี", "Udon Thani", "เมืองอุดรธานี", "หมากแข้ง", "41000"),
]
STREETS = ["ถนนรามคำแหง", "ถนนพหลโยธิน", "ถนนลาดพร้าว", "ถนนสุขุมวิท", "ถนนเพชรเกษม",
           "ถนนมิตรภาพ", "ถนนนิมมานเหมินท์", "ถนนสุขุมวิท", "ถนนงามวงศ์วาน", "ถนนแจ้งวัฒนะ"]
VILLAGES = ["หมู่บ้านพฤกษา", "หมู่บ้านเดอะซิตี้", "คอนโดลุมพินี", "หมู่บ้านชัยพฤกษ์", "หมู่บ้านศุภาลัย",
            "หอพักสุขใจ", "คอนโดศุภาลัยวิลล์"]

# (Thai name, short code, account format)
BANKS = [
    ("กสิกรไทย", "KBANK", "3-1-5-1"), ("ไทยพาณิชย์", "SCB", "3-1-5-1"), ("กรุงเทพ", "BBL", "3-1-5-1"),
    ("กรุงไทย", "KTB", "3-1-5-1"), ("กรุงศรีอยุธยา", "BAY", "3-1-5-1"), ("ทหารไทยธนชาต", "TTB", "3-1-5-1"),
    ("ออมสิน", "GSB", "12"),
]
FREE_MAIL = ["gmail.com", "gmail.com", "gmail.com", "hotmail.com", "outlook.com", "yahoo.com", "icloud.com"]

# industry -> [(department, positions from junior to senior)]
ORG_UNITS = {
    "general": [("Finance", ["Accounting Clerk", "Accountant", "Senior Accountant", "Finance Manager"]),
                ("IT", ["IT Support", "System Administrator", "Senior Developer", "IT Manager"]),
                ("Sales", ["Sales Executive", "Senior Sales Executive", "Sales Manager"]),
                ("HR", ["HR Officer", "HR Business Partner", "HR Manager"]),
                ("Operations", ["Operations Officer", "Supervisor", "Operations Manager"]),
                ("Procurement", ["Purchasing Officer", "Senior Buyer", "Procurement Manager"]),
                ("Support", ["Customer Support", "Team Lead"])],
    "hospital": [("Nursing", ["Nurse Aide", "Practical Nurse", "Registered Nurse", "Head Nurse"]),
                 ("Internal Medicine", ["Registered Nurse", "Resident", "Physician", "Head of Department"]),
                 ("Surgery", ["Registered Nurse", "Resident", "Surgeon"]),
                 ("Emergency", ["EMT", "Registered Nurse", "Emergency Physician"]),
                 ("Pharmacy", ["Pharmacy Assistant", "Pharmacist", "Chief Pharmacist"]),
                 ("Laboratory", ["Lab Assistant", "Medical Technologist", "Lab Supervisor"]),
                 ("Radiology", ["Radiographer", "Radiologist"]),
                 ("Medical Records", ["Ward Clerk", "Medical Coder", "Records Supervisor"]),
                 ("Finance", ["Cashier", "Claims Officer", "Finance Manager"]),
                 ("IT", ["IT Support", "HIS Administrator", "IT Manager"])],
    "bank": [("Branch Network", ["Teller", "Customer Service Officer", "Assistant Branch Manager", "Branch Manager"]),
             ("Retail Banking", ["Sales Officer", "Relationship Manager", "Senior Relationship Manager"]),
             ("Credit", ["Credit Officer", "Credit Analyst", "Credit Manager"]),
             ("Operations", ["Operations Officer", "Reconciliation Officer", "Operations Manager"]),
             ("Compliance", ["Compliance Officer", "AML Analyst", "Head of Compliance"]),
             ("Risk", ["Risk Analyst", "Senior Risk Analyst", "Risk Manager"]),
             ("Collections", ["Collector", "Collection Supervisor"]),
             ("Treasury", ["Treasury Dealer", "Treasury Manager"]),
             ("IT", ["Application Support", "Core Banking Engineer", "IT Manager"])],
    "university": [("Engineering", ["Lecturer", "Assistant Professor", "Associate Professor"]),
                   ("Science", ["Lecturer", "Assistant Professor", "Associate Professor", "Professor"]),
                   ("Business", ["Lecturer", "Assistant Professor", "Associate Professor"]),
                   ("Liberal Arts", ["Lecturer", "Assistant Professor"]),
                   ("Registrar", ["Academic Officer", "Registrar Officer", "Head of Registrar"]),
                   ("Library", ["Library Assistant", "Librarian"]),
                   ("IT Center", ["IT Support", "System Administrator", "IT Director"]),
                   ("Finance", ["Finance Officer", "Accountant", "Finance Director"]),
                   ("Student Affairs", ["Student Affairs Officer", "Head of Student Affairs"])],
    "ecommerce": [("Warehouse", ["Picker", "Packer", "Warehouse Supervisor", "Warehouse Manager"]),
                  ("Customer Service", ["CS Agent", "CS Team Lead", "CS Manager"]),
                  ("Marketplace Ops", ["Ops Executive", "Ops Supervisor", "Head of Ops"]),
                  ("Marketing", ["Content Creator", "Performance Marketer", "Marketing Manager"]),
                  ("Merchandising", ["Merchandiser", "Category Manager"]),
                  ("Engineering", ["Backend Engineer", "Senior Engineer", "Engineering Manager"]),
                  ("Logistics", ["Dispatcher", "Logistics Coordinator", "Logistics Manager"]),
                  ("Finance", ["Accountant", "Finance Manager"])],
    "factory": [("Production", ["Operator", "Operator", "Line Leader", "Production Supervisor", "Production Manager"]),
                ("Quality Control", ["QC Inspector", "QC Engineer", "QA Manager"]),
                ("Maintenance", ["Maintenance Technician", "Maintenance Engineer", "Maintenance Manager"]),
                ("Warehouse", ["Forklift Driver", "Store Keeper", "Warehouse Supervisor"]),
                ("Engineering", ["Process Engineer", "Automation Engineer", "Engineering Manager"]),
                ("Planning", ["Planner", "PC/MC Supervisor"]),
                ("Safety", ["Safety Officer", "Safety Manager"]),
                ("Procurement", ["Purchasing Officer", "Procurement Manager"]),
                ("HR", ["HR Officer", "HR Manager"])],
}
ORG_UNITS["corporate"] = ORG_UNITS["general"]
INDUSTRY_DEPARTMENTS = {k: [d for d, _ in v] for k, v in ORG_UNITS.items()}
SALARY_RANGE = {"general": (15000, 85000), "corporate": (15000, 150000), "hospital": (14000, 160000), "bank": (18000, 180000),
                "university": (15000, 95000), "ecommerce": (13000, 140000), "factory": (11000, 75000)}

# ICD-10 codes with Thai wording a clinician would write.
DIAGNOSES = [
    ("E11.9", "เบาหวานชนิดที่ 2"), ("I10", "ความดันโลหิตสูง"), ("J00", "ไข้หวัด"),
    ("J45.9", "หอบหืด"), ("K29.7", "กระเพาะอาหารอักเสบ"), ("E78.5", "ไขมันในเลือดสูง"),
    ("M54.5", "ปวดหลังส่วนล่าง"), ("N39.0", "กระเพาะปัสสาวะอักเสบ"), ("A90", "ไข้เลือดออก"),
    ("J18.9", "ปอดอักเสบ"), ("R51", "ปวดศีรษะ"), ("K35.8", "ไส้ติ่งอักเสบเฉียบพลัน"),
    ("O80", "คลอดปกติ"), ("Z00.0", "ตรวจสุขภาพประจำปี"), ("N18.5", "ไตวายเรื้อรังระยะที่ 5"),
]
ALLERGIES = ["ไม่มี", "ไม่มี", "ไม่มี", "ไม่มี", "Penicillin", "Sulfa", "อาหารทะเล", "Aspirin", "NSAIDs",
             "ไม่ทราบ", "แพ้ยา Amoxicillin (ผื่น)"]
SCHEMES = ["บัตรทอง (UC)", "ประกันสังคม", "ข้าราชการ", "ชำระเอง", "ประกันเอกชน", "ประกันสังคม", "บัตรทอง (UC)"]
CLINICS = ["OPD อายุรกรรม", "OPD ศัลยกรรม", "OPD กุมารเวช", "ER", "คลินิกเบาหวาน", "คลินิกไต",
           "OPD สูติ-นรีเวช", "ตรวจสุขภาพ"]
DRUGS = [("Metformin", "500 mg", "1 เม็ด วันละ 2 ครั้ง หลังอาหารเช้า-เย็น"),
         ("Amlodipine", "5 mg", "1 เม็ด วันละ 1 ครั้ง หลังอาหารเช้า"),
         ("Simvastatin", "20 mg", "1 เม็ด ก่อนนอน"),
         ("Paracetamol", "500 mg", "1-2 เม็ด ทุก 4-6 ชม. เวลาปวด"),
         ("Omeprazole", "20 mg", "1 แคปซูล ก่อนอาหารเช้า 30 นาที"),
         ("Amoxicillin", "500 mg", "1 แคปซูล วันละ 3 ครั้ง หลังอาหาร จนหมด"),
         ("Losartan", "50 mg", "1 เม็ด วันละ 1 ครั้ง"),
         ("Salbutamol MDI", "100 mcg", "พ่น 2 ครั้ง เวลาหอบ"),
         ("Insulin glargine", "100 U/ml", "ฉีด 14 ยูนิต ก่อนนอน"),
         ("Cetirizine", "10 mg", "1 เม็ด ก่อนนอน")]
BLOOD = ["O+", "O+", "A+", "B+", "B+", "AB+", "O-", "A-", ""]

FACULTIES = [("Engineering", "วิศวกรรมศาสตร์", "05", ["Computer Engineering", "Civil Engineering",
                                                         "Electrical Engineering", "Industrial Engineering"]),
             ("Science", "วิทยาศาสตร์", "02", ["Computer Science", "Mathematics", "Chemistry", "Statistics"]),
             ("Business", "บริหารธุรกิจ", "08", ["Accounting", "Marketing", "Finance", "Logistics"]),
             ("Liberal Arts", "ศิลปศาสตร์", "03", ["English", "Japanese", "Tourism", "Thai"]),
             ("Nursing", "พยาบาลศาสตร์", "11", ["Nursing Science"])]
STUDENT_STATUS = ["ปกติ", "ปกติ", "ปกติ", "ปกติ", "ปกติ", "ปกติ", "ปกติ", "รอพินิจ", "ลาพักการศึกษา", "พ้นสภาพ"]

PRODUCTS = [("SKU-10231", "หูฟังบลูทูธ TWS รุ่น Air Pro", 590), ("SKU-10877", "สายชาร์จ USB-C 1 เมตร", 129),
            ("SKU-20014", "ครีมกันแดด SPF50 50ml", 349), ("SKU-20590", "เซรั่มวิตามินซี 30ml", 459),
            ("SKU-31002", "หม้อทอดไร้น้ำมัน 5.5L", 1890), ("SKU-31440", "พัดลมตั้งโต๊ะ 16 นิ้ว", 790),
            ("SKU-40021", "เสื้อยืดคอกลม Oversize", 199), ("SKU-40388", "กางเกงยีนส์ทรงกระบอก", 690),
            ("SKU-50110", "อาหารแมว 1.2 kg", 285), ("SKU-60075", "กระเป๋าเป้กันน้ำ 25L", 1150),
            ("SKU-70003", "เคสโทรศัพท์กันกระแทก", 159), ("SKU-80412", "นมอัลมอนด์ 1L x 12", 864)]
CARRIERS = [("Thailand Post", "E{L}{L}{D9}TH"), ("Kerry Express", "KER{D10}"),
            ("Flash Express", "TH{D11}"), ("J&T Express", "8{D11}")]
ORDER_STATUS = ["ชำระแล้ว", "จัดส่งแล้ว", "จัดส่งแล้ว", "จัดส่งสำเร็จ", "จัดส่งสำเร็จ", "รอชำระ", "ยกเลิก",
                "คืนเงินแล้ว", "อยู่ระหว่างแพ็ค"]
TIERS = ["Member", "Member", "Silver", "Silver", "Gold", "Platinum"]

ACCOUNT_TYPES = ["ออมทรัพย์", "ออมทรัพย์", "ออมทรัพย์", "กระแสรายวัน", "ฝากประจำ 12 เดือน", "ฝากประจำ 24 เดือน"]
ACCOUNT_STATUS = ["ปกติ", "ปกติ", "ปกติ", "ปกติ", "ปกติ", "ไม่เคลื่อนไหว", "อายัด", "ปิดบัญชี"]
# (type, sign, channels, amount range)
TXN_TYPES = [("โอนออก PromptPay", -1, ["Mobile Banking"], (20, 15000)),
             ("โอนออก PromptPay", -1, ["Mobile Banking"], (50, 3000)),
             ("รับโอน", 1, ["Mobile Banking", "Internet Banking"], (100, 48000)),
             ("ถอนเงิน ATM", -1, ["ATM"], (500, 20000)),
             ("ชำระบิล", -1, ["Mobile Banking", "Internet Banking"], (150, 6500)),
             ("ฝากเงินสด", 1, ["CDM", "สาขา"], (1000, 90000)),
             ("ดอกเบี้ย", 1, ["ระบบ"], (1, 900)),
             ("ค่าธรรมเนียม", -1, ["ระบบ"], (10, 35)),
             ("โอนออกต่างธนาคาร", -1, ["Mobile Banking", "Internet Banking", "สาขา"], (500, 250000)),
             ("เงินเดือน", 1, ["ระบบ"], (15000, 85000))]
BILLERS = ["การไฟฟ้านครหลวง", "การไฟฟ้าส่วนภูมิภาค", "การประปานครหลวง", "AIS", "TRUE", "3BB",
           "บัตรเครดิต", "ประกันชีวิต", "SHOPEE PAY", "LINE MAN"]
BRANCHES = ["สาขาสยามพารากอน", "สาขาเซ็นทรัลลาดพร้าว", "สาขาบางนา", "สาขารังสิต", "สาขาหาดใหญ่",
            "สาขานิมมานเหมินท์", "สาขาศรีราชา", "สำนักงานใหญ่"]

# (Thai, romanised) parts of supplier names; the romanised form becomes the mail domain.
COMPANY_WORDS = [("ไทย", "thai"), ("สยาม", "siam"), ("รุ่งเรือง", "rungruang"), ("เจริญ", "charoen"),
                 ("อินเตอร์", "inter"), ("เทค", "tech"), ("ซัพพลาย", "supply"), ("พลาสติก", "plastic"),
                 ("เมทัล", "metal"), ("แพ็คเกจจิ้ง", "packaging"), ("เคมีคอล", "chemical"),
                 ("โลจิสติกส์", "logistics"), ("อิเล็กทรอนิกส์", "electronics"), ("ฟู้ด", "food"),
                 ("ยูเนี่ยน", "union"), ("แปซิฟิก", "pacific")]
COMPANY_TYPES = ["บริษัท {} จำกัด", "บริษัท {} จำกัด", "ห้างหุ้นส่วนจำกัด {}", "บริษัท {} จำกัด (มหาชน)"]
TERMS = ["Net 30", "Net 30", "Net 45", "Net 60", "COD", "Net 15"]
LINES = ["LINE-A1", "LINE-A2", "LINE-B1", "LINE-C3", "PRESS-02", "INJ-05", "CNC-11"]
FG_CODES = ["FG-BRK-2201", "FG-HSG-1180", "FG-PNL-0457", "FG-CAP-3302", "FG-BKT-7710", "FG-GSK-0921"]
DEFECTS = ["", "", "", "", "Short shot", "Burr", "Scratch", "Dimension NG", "Color mismatch", "Flash"]
