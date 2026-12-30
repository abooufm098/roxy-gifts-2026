# هدايا الفنيين ROXY 2026

نظام هدايا الفنيين: واجهة ثابتة على GitHub Pages + قاعدة بيانات Supabase.
المشرفين يدخلوا بيوزر وباسورد، يكتبوا كود الفني وكود الهدية، والإرسال
يتسجل ويقفل كود الفني نهائيًا. مفيش لوحة إدارة — الإدارة من Supabase مباشرة.

## النشر (مرة واحدة)

1. **Supabase**: مشروع جديد → SQL Editor → شغّل `supabase/schema.sql`
   وبعده `supabase/seed.sql` (البيانات التجريبية + حساب mohamed).
   ⚠️ `seed.sql` ما يتنشرش في الريبو العام لأنه فيه الباسورد المؤقت.
2. **الواجهة**: من Supabase → Project Settings → API خد Project URL و
   anon public key وحطهم في `config.js`.
   (الـ anon key آمن للنشر: RLS مقفول والوصول من دوال RPC بس.
   ممنوع منعًا باتًا وضع service_role key في الواجهة أو الريبو.)
3. **GitHub**: ريبو عام `roxy-gifts-2026`، ارفع الريبو زي ما هو (index.html في الجذر)،
   وبعدين Settings → Pages → Deploy from branch `main` / root.
   الرابط: https://abooufm098.github.io/roxy-gifts-2026/

## الإدارة (Muse / صاحب المشروع)

- إضافة مشرف: `insert into supervisors(name,username,password_hash)
  values('الاسم','user',crypt('الباسورد',gen_salt('bf')));`
- تغيير باسورد: `update supervisors set password_hash=crypt('جديد',gen_salt('bf'))
  where username='mohamed';`
- استيراد الفنيين/الهدايا الحقيقية: Table Editor → Import data from CSV،
  أو insert جماعي. الأعمدة: technicians(code,name,mobile,governorate,centre,balance)
  و gifts(code,name,value,details). مفيش عمود مندوب.
- مسح التجريبي قبل الشغل الحقيقي:
  `delete from technicians where is_sample; delete from gifts where is_sample;`
  (لو اتسجلت عمليات تجريبية امسحها الأول: `delete from operations;`)
- العمليات المسجلة: جدول `operations`
  (op_number, supervisor_name, tech_code, governorate, gift_code, created_at)
  — دي اللي هتتصدر لشيت جوجل على حساب محمد بعد ربط Google Sheets.

## الأمان

- RLS مفعّل على كل الجداول من غير policies: الواجهة ما تقدرش تقرا أي جدول مباشرة.
- الوصول الوحيد 4 دوال RPC بـ security definer: دخول، بحث فني، بحث هدية، إرسال.
- الباسوردات مشفرة bcrypt في قاعدة البيانات، ومش موجودة في الواجهة.
- منع التكرار بقيد unique على operations.tech_code في قاعدة البيانات نفسها.
- بيانات الفني بتظهر لكود واحد بس وبعد تسجيل الدخول، مفيش قائمة جماعية.

<!-- deploy trigger 2026-12-30 -->
