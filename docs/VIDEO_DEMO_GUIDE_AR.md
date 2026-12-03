# دليل تصوير العرض المباشر للدكتور (CyberGuard CPS v4 + S7-1500 + Factory I/O)

هذا الدليل مجهّز لتصوير فيديو عملي يوضح **الفرق بين تشغيل المنظومة بدون حماية CyberGuard الفيزيائية-السيبرانية vs تشغيلها مع الموديل الكامل + التوأم الفيزيائي الحقيقي (`candidate-ics-level-control-v4-v2`)**.

---

## الخطوة 1 — تشغيل بيئة المحاكاة (نفس إعدادك المعتاد)
1. افتح **S7-PLCSIM Advanced V5.0** وشغّل جهاز `PLC_LevelCtrl` على `192.168.10.1` (`PLCSIM Virtual Eth. Adapter`).
2. افتح **Factory I/O** ← مشهد **Level Control** ← اضغط `CONNECT` وتأكد من علامة الاتصال الخضراء وتشغيل المشهد (`Run`).
3. شغّل **CyberGuard** كمسؤول (لكي يلتقط الحزم من كرت المحاكاة `Ethernet 3` تلقائياً):
   ```bat
   run.bat --live
   ```
   تأكد من شاشة الـ Console عند البدء أنها تعرض:
   - `Active Bundle: data/models/candidates/candidate-ics-level-control-v4-v2`
   - `PLC Sniffer Iface: Ethernet 3 (192.168.10.100)`
   - `Sniffer Mode: Auto-Sniff Enabled`

4. في المتصفح (`http://127.0.0.1:8000`)، افتح **Live Operations** (وشاشة Factory I/O بجانبه على نصف الشاشة الثاني).

---

## الخطوة 2 — المشهد الأول: الهجوم **بدون** CyberGuard (المصنع مكشوف)
1. داخل صفحة **Live Operations** اضغط **Stop Live Capture** (أو قبل تشغيل `--live`) لإظهار حالة النظام بدون الموديل.
2. افتح نافذة أوامر في مجلد المشروع وشغّل:
   ```bat
   python scripts/demo_live_plc_video.py
   ```
3. تحقق بالخيار `[1]`، ثم نفّذ الخيار `[3]` (**Setpoint Manipulation: `9.2V`**) أو `[4]` (**Actuator Tampering: تفريغ قسري**):
   * **ما يراه الدكتور:** المنسوب في خزان **Factory I/O** يرتفع بشكل خطر نحو الفيضان أو يفرغ تماماً، وصمامات الخزان تتحرك بأمر المهاجم، ولا توجد أي حماية أو إنذار (`CAPTURE STOPPED`).
   * بعد 12 ثانية يستعيد السكربت الـ PLC بأمان تلقائياً.

---

## الخطوة 3 — المشهد الثاني: نفس الهجوم **مع** CyberGuard CPS v4 + التوأم الفيزيائي
1. اضغط **Start Live Capture** في **Live Operations** (أو أعد تشغيل `run.bat --live`)، وشغّل التحديث التلقائي أو راقب **Live Alerts**.
2. من قائمة السكربت نفّذ الهجمات بالتسلسل:
   * الخيار `[2]` (**Normal Operation**): الخزان مستقر عند `5.0V` (`150cm`)، و`Res < 2.0` ولا إنذارات.
   * الخيار `[3]` (**`Setpoint_Manipulation`**): حزم `S7comm` تبدو نظامية بروتوكولياً، لكن التوأم الفيزيائي يلتقط الخروج الحركي فوراً وتظهر في الواجهة هجمة **`Setpoint_Manipulation`**.
   * الخيار `[4]` (**`Actuator_Tampering`**): التلاعب بصمام الملء والتفريغ يرفع **`actuation_safety_conflict`** ويطلق إنذار **`Actuator_Tampering`**.
   * الخيار `[5]` (**`Sensor_Drift`**): حقن انحياز `+2.8V` على حساس المنسوب ← يظهر إنذار **`Sensor_Drift`**.
   * الخيار `[6]` (**`PortScan`**) و`[7]` (**`Query_Rate_Flood`**): رصد المسح الشبكي والفيضان.
3. يمكنك بعدها فتح تبويب **CPS Safety / Formal Verifier** واختيار أي تنبيه ليُحمّل `Smart Log` وقيم `physical_residual_score` و`actuation_safety_conflict` وفحص قاعدة الأمان `Invariant I5` (`Z3`).

---

## الخطوة 4 — عرض أرقام المقارنة العلمية (إثبات `A2` بدون التوأم vs `A4` كامل)
لاختتام الفيديو بالدليل البحثي القاطع (`932` تدفقاً محتجزاً):
```bat
python scripts/demo_live_plc_video.py --attack offline_comparison
```
يعرض مقارنة مباشرة توثّق أن الموديل الشبكي وحده يفوت **`79.55%`** من هجمات `Actuator_Tampering` و**`86.05%`** من `Setpoint_Manipulation`، بينما يحقق **CyberGuard CPS v4** نسبة **`100%`** لكليهما و**`Macro-F1 = 0.9469`**.
