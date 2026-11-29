# ربط Patch Agent لدومين Web - إضافة على Network

الـAgent نفسه ونفس LangGraph والعقد المشترك `agentic-v1`. ملفات Network القديمة
والـCLI القديم لم تتغير. شغّل امتداد Web من `python -m app.agents.patch.web`.

## الـInput المطلوب

`WebPatchInput` يحتوي `patch` بالعقد القديم + `web_context`، ومراجع مؤكدة للـfinding،
الحالة الحالية، الوظائف المطلوبة، والاستعادة. راجع `input.schema.json` وأمثلة
`examples/*.input.json`. يجب أن يكون `patch.research_query.domain` مساويًا `WEB`.

| مرجع PDF | الحقل في التنفيذ |
| --- | --- |
| confirmed_finding_ref | نفس المرجع + patch.finding وproof refs من Findings service |
| root_cause_context | patch.finding.root_cause + web_context.trust_boundary |
| current_state_ref | المرجع + snapshot بملفات محددة ومحتوى دقيق وdigest وbuild revision |
| required_functionality | المرجع + normal_use_rules وchecks مستقلة وendpoints وroles |
| repair_options | repair_guidance ومصادر البحث والتحويلات المعتمدة في الـregistry |
| management_capabilities | capability/version والملفات المسموح تعديلها والمشغّل المراجع |
| verification_environment | حقول التحقق القديمة + twin_properties المناسبة للثغرة |
| recovery_context | المرجع + recovery_constraints والتغييرات العكسية |

إسلام وآية يحلّان المراجع من مصادر موثوقة، ويراجعان النطاق والـorigin والـroles
والـbuild والأدلة والصلاحيات في كل خطوة. وجود UUID في الطلب لا يثبت صحته أو ملكيته.

## الـOutput

`WebExecutionReport.core` يحتفظ بـExecutionReport القديم. `web_context_ref` يربط
السياق بقرار المستخدم والنتيجة المحددة. `web_proposal_refs` تشير إلى عرض PatchProposal
المذكور في الـPDF: proposal_id/version وfinding_refs وtarget_refs وbase_state_digest
وexact_change_ref وrepair_rationale وalternatives_and_limits وخطط التحقق والتطبيق
والرجوع وverification_result_refs. التغيير الدقيق يحتوي unified diff وhashes قبل/بعد.

كل بيانات الويب Artifacts منفصلة تدخل في `artifact_refs`؛ لا نضيف حقولًا للعقد
المشترك. كل مالك يقرأ أمثلة الـJSON والـschemas؛ قارن المنتج والمستهلك قبل الربط.
أمثلة artifacts المصاحبة صناعية، ومراجع الـupstream فيها أمثلة وليست سجلات فريقكم.

## القرار والتطبيق

الواجهة تعرض `core.decision_request_ref` وتُرسل PatchSelection. الخدمة تعيد فحص
`web_context_ref` والنطاق والحالة. `REPORT_ONLY` يخرج توصية منظمة دون التطبيق.
`APPLY_TWIN` و`APPLY_REAL` يحتاجان نجاح تحقق Twin ومرحلة PATCH_APPLY. التطبيق الحقيقي
يحتاج موافقة دقيقة وGateway وRunner فعليين من الـBackend. مفيش تطبيق حقيقي بالـCLI.
الحالة APPLIED لا تغلق finding؛ يظل Retest مستقل مطلوبًا. النتيجة غير المعروفة
تتوقف عند RECONCILE_REQUIRED ولا يعاد إرسالها بمفتاح جديد لتجاوز التوقف.

## حدود التسليم الحالي

سبع عائلات إصلاح مراجعة: Access Control وSQLI وHTML-text XSS وCSRF وCookie Flags
وHeaders وRedirects. البحث يدعم NVD وOSV وإرشادات OWASP وروابط الشركات المختارة.
لإضافة إطار/ثغرة جديدة، أضف transformation معتمدة ونسخة capability واختبارات مناسبة؛
الحالات غير المدعومة تكون guidance-only. ليست تغطية لكل ثغرات الويب.

المعمل ينفذ كودًا مراجعًا وطلبات HTTP داخل ASGI معزول، ويراجع roles والوظائف
والـrollback. ليس متصفحًا أو HTTPS خارجيًا أو نشرًا على جهاز حقيقي. التخزين والـclaims
في الـTwin المحلي داخل العملية؛ النسخة الفعلية تحتاج تخزينًا دائمًا وreconciliation.
