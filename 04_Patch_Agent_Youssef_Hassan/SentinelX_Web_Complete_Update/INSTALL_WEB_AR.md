# إضافة دومين الويب إلى Patch Agent

هذه الباكدج تشمل كل ملفات الويب الموجودة في النسخة المحلية: الحالات السبعة السابقة + مسار توليد الإصلاحات العام الجديد، مع العقود والاختبارات والتوثيق.

## الإضافة للمشروع

فك محتويات الـZIP داخل فولدر SentinelX_AI نفسه، بحيث تندمج فولدرات app وdocs وtests وscripts مع الفولدرات الموجودة بنفس الأسماء. لا تنشئ فولدر patch جديدًا ولا تضع الباكدج داخل app/agents/patch مباشرة.

المسار النهائي للكود: app/agents/patch/web/
المسار النهائي للإضافة العامة: app/agents/patch/web/code/

الباكدج لا تحتوي على ملفات نواة Patch/Network ولا تعدلها. هي تعتمد على نفس نسخة Patch التي طُورت عليها الإضافة؛ إذا كانت النسخة الأخرى أقدم، يجب التأكد من توافق نواة Patch قبل الربط. WEB_UPDATE_MANIFEST.json يسجل بصمات النواة المطلوبة وبصمات الملفات المنقولة، ولا يحتوي على بيانات أهداف أو أسرار.

## التشغيل

من فولدر المشروع، مع وجود بيئة Python واعتماديات المشروع، وOllama والموديل وDocker Desktop:

```sh
.venv/bin/python -m pytest tests/agents/test_patch_web*.py -q
.venv/bin/python -m app.agents.patch.web.code --demo pagination --research live --delivery report
```

المثال العام يحتاج صورة الاختبار محليًا؛ يمكن تثبيتها مرة واحدة:

```sh
docker pull python:3.13-alpine
```

الأمر app.agents.patch.web يشغل وضع الحالات السبعة السابق؛ الأمر app.agents.patch.web.code يشغل الوضع العام الجديد.

راجع app/agents/patch/web/code/README.md لطريقة الاستخدام وACCEPTANCE.md للنتائج الفعلية. نجاح اختبارات البرنامج لا يعني نجاح Qwen في إصلاح كل مشكلة. Qwen 2B لم يعتمد إصلاحًا كاملًا في التجارب المسجلة. التطبيق الحالي تجربة معزولة؛ الربط بمنصة Twin أو هدف حقيقي يحتاج المحولات المناسبة.

الباكدج لا تشمل .env أو API keys أو ملفات private-evidence أو .venv أو بيانات أهداف.
