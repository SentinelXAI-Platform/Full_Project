# Retest Agent — Web & Network Update (`web_update`)

هذا المجلد (`web_update`) يمثل التحديث الشامل لإيجنت الـ **Retest (الدور رقم 05 في SentinelX AI)** لإضافة دعم كامل ومبني من الصفر لاختبار وإعادة التحقق من أهداف الويب (**Web Targets: APIs, Web Apps, Microservices, Endpoints**) بالتوازي مع استمرار دعم أهداف الشبكة (**Network Targets**).

---

## 💡 فكرة الإيجنت والفارق بين Network و Web Targets

### 1. ما هو إيجنت Retest؟
في منظومة **SentinelX AI**، دور إيجنت Retest ليس تنفيذ الهجمات أو تطبيق الترقيعات (Patches)، بل **إعادة التحقق المستقل والمحايد** مما يلي:
1. هل الثغرة أو نقطة الضعف المُكتشفة سابقاً أُغلقت بالفعل بعد تطبيق الترقيع؟ (**Negative Test / Security Checks**)
2. هل تم اختبار أشكال الالتفاف والتنويعات المختلفة على المدخلات؟ (**Variation Checks**)
3. هل وظائف النظام الطبيعية ومسارات المستخدمين المشروعة ما زالت تعمل دون أي تعطل؟ (**Positive Test / Functional Checks**)
4. هل البيئة وحالة السيرفر تعمل بكفاءة؟ (**Control and Health Checks**)

### 2. الفارق بين أهداف الشبكة (Network) وأهداف الويب (Web):
* **في أهداف الشبكة (Network Targets):**
  - الاختبار يركز على: العناوين (IPs/Subnets)، والمنافذ (Ports)، وقواعد جدار الحماية (Firewall rules)، وبروتوكولات النقل (TCP/UDP reachability).
* **في أهداف الويب (Web Targets):**
  - الاختبار يركز على طبقة التطبيق (Layer 7): المسارات (Endpoints/URLs)، طرق HTTP (GET, POST, PUT, DELETE, etc.)، الترويسات (Headers, Cookies, JWT Bearer tokens)، والبيانات (JSON bodies, query parameters).
  - أنواع الثغرات: حقن البيانات (SQLi, Command Injection, SSRF), التحكم في الوصول والصلاحيات (IDOR, Broken Access Control, Auth Bypass), إعدادات الأمان (CORS, Security Headers مثل CSP/HSTS), ومسارات الملفات (Path Traversal).

---

## 🛠️ القدرات الجديدة المُسجلة لاختبار الويب (Web Capabilities)

داخل ملف [`capability_registry.py`](capability_registry.py)، تم بناء أدوات فحص حتمية (Deterministic Executors) لا تعتمد على تخمين الموديل:

| القدرة (Capability ID) | الوظيفة والمعاملات | المعايير ونوع الدليل |
|---|---|---|
| `web.http_request_check@v1` | إرسال طلب HTTP مخصص (URL, Method, Headers, Query Params, Body) | التحقق من كود الاستجابة (Status Code)، والزمن (Latency)، والتأكد من وجود نصوص متوقعة أو غياب نصوص ممنوعة (Data Leaks). |
| `web.vuln_retest_check@v1` | إرسال حمولة الثغرة (Exploit Payload) لمعرفة هل لا تزال تتكرر | إذا تم رفض الطلب (مثلاً 400/403/422) أو تنقيته دون ظهور أخطاء أو بيانات مسربة، النتيجة تكون `NOT_REPRODUCIBLE` (نجاح أمني). |
| `web.service_health_check@v1` | فحص صحة واستجابة تطبيق الويب للمسارات الطبيعية | التأكد من أن كود الاستجابة بين 200 إلى 399 وأن الخادم يعمل بكفاءة. |
| `web.auth_access_check@v1` | فحص حدود الصلاحيات (RBAC / IDOR) | إرسال طلبين: طلب غير مصرح به (يجب أن يُرفض بكود 401/403) وطلب مصرح به لمستخدم شرعي (يجب أن ينجح بكود 200). |
| `web.security_headers_check@v1` | فحص ترويسات الأمان | التأكد من وجود ترويسات مثل `Content-Security-Policy`, `Strict-Transport-Security`, `X-Content-Type-Options`. |
| `connectivity_check@v1` | فحص اتصال شبكي عبر TCP | متوافق مع أهداف الشبكة القديمة للبيئات الهجينة. |

---

## 🔒 القواعد الصارمة المفروضة برمجيًا (Contract Enforcement)

وفقاً لعقد SentinelX: *"The model proposes; deterministic services authorize, persist, and decide authoritative states."*
يتم فرض القواعد التالية برمجيًا في [`agent.py`](agent.py) فوق استجابة نموذج الذكاء الاصطناعي:

1. **غياب أي فحص إلزامي يمنع PASS:**
   لو لم تتوفر `security_check_results` أو `functional_check_results`، أو كان هناك تنويعات `related_variations` بدون نتائج `variation_check_results`، يتم خفض النتيجة فوراً إلى `INCONCLUSIVE`.
2. **فشل الفحص الوظيفي يحول الحكم إلى FAIL:**
   لو نجح فحص الحماية (تم حجب الهجوم) لكن فحص المسار الشرعي فشل (مثلاً الخادم أصبح يعطي 500 للمستخدمين العاديين بسبب ترقيع خاطئ)، يتم تحويل الحكم فوراً إلى `FAIL` لأن الترقيع كسر وظيفة النظام.
3. **بيئة المحاكاة (TWIN) لا يمكنها إغلاق ثغرة حقيقية (REAL):**
   لو كان `environment_kind` هو `TWIN` أو `BOTH`، يتم منع أي توصية بإغلاق الثغرة الأصلية ويُفرض Gate من نوع `REVIEW` مع تحويل الحالة إلى `NEEDS_REVIEW`.
4. **فشل الاختبار يتطلب إعادة التخطيط (Replanning):**
   في حالة `FAIL`، يُمنع افتراض إعادة تطبيق نفس الترقيع تلقائياً، ويتم توجيه الدليل لإعادة التخطيط بالعودة لدور Patch.
5. **عدم اختلاق أدوات أو معرفات:**
   النموذج مقيد حصراً بالقدرات المُعطاة له في قائمة `available_capabilities`.

---

## 📁 هيكلية الملفات داخل `web_update`

```
web_update/
├── schemas.py                 # نماذج Pydantic الصارمة لعقود الويب والشبكة
├── capability_registry.py     # المنفذات الحتمية لفحوصات الويب والشبكة
├── prompts.py                 # System Prompt و User Prompt الخاص بنموذج Gemini
├── gemini_client.py           # عميل Gemini يدعم google.genai و google.generativeai
├── agent.py                   # المنطق الرئيسي وفرض قواعد العقد (RetestAgent)
├── main.py                    # واجهة تشغيل سطر الأوامر (CLI)
├── server.py                  # خادم HTTP بواجهة FastAPI
├── example_web_input.json     # مثال متكامل لطلب إعادة تحقق من ثغرة ويب (SQLi + IDOR)
├── example_network_input.json # مثال متكامل لطلب إعادة تحقق من شبكة (Firewall Rule)
├── test_agent.py              # مجموعة اختبارات شاملة للتحقق من كافة السيناريوهات
├── requirements.txt           # مكتبات بايثون المطلوبة
└── README.md                  # دليل التوثيق والتشغيل
```

---

## 🚀 كيفية التشغيل والتجربة

### 1. تشغيل الاختبارات الآلية (Test Suite)
تتضمن بيئة اختبار مدمجة تعمل دون الحاجة لـ API Key خارجي لاختبار منطق الفحص وقواعد العقد:
```bash
cd web_update
python test_agent.py
```

### 2. تشغيل الإيجنت عبر سطر الأوامر (CLI)
قم بتعيين مفتاح Gemini وتشغيل الفحص على مثال الويب:
```bash
# على ويندوز (PowerShell):
$env:GEMINI_API_KEY="your-gemini-api-key"
python main.py example_web_input.json

# أو تنفيذ الفحص الحتمي أيضاً:
python main.py example_web_input.json --execute
```

### 3. تشغيل الخدمة عبر HTTP (FastAPI)
```bash
uvicorn server:app --host 0.0.0.0 --port 8005
```
- المسار الرئيسي: `POST /v1/retest/run`
- فحص القدرات المتاحة: `GET /capabilities`
- حالة الخدمة: `GET /health`
