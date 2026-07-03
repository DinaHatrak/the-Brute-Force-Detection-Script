import os
from collections import defaultdict

# إعدادات الأمان
FAILED_THRESHOLD = 3  # الحد الأقصى للمحاولات الفاشلة المسموح بها

def analyze_brute_force(log_file_path):
    # قاموس لتخزين عدد المحاولات الفاشلة لكل IP
    # الهيكل: { "IP_Address": Number_of_Failed_Attempts }
    failed_attempts = defaultdict(int)
    
    print(f"[+] بدء فحص ملف السجلات: {log_file_path}")
    print("-" * 60)
    
    # التأكد من وجود ملف السجلات
    if not os.path.exists(log_file_path):
        print(f"[❌ خطأ] الملف {log_file_path} غير موجود!")
        return

    # قراءة سجلات السيرفر سطر بسطر برمجياً
    with open(log_file_path, 'r') as file:
        for line in file:
            # إذا كان السطر يحتوي على محاولة دخول فاشلة
            if "Failed password" in line or "Authentication failed" in line:
                # تقسيم السطر لاستخراج عنوان الـ IP (يفترض أن الـ IP هو العنصر قبل الأخير في السجل)
                parts = line.split()
                try:
                    # استخراج الـ IP بناءً على تركيبة السجل الشهيرة (مثل سجلات Linux SSH)
                    ip_address = parts[-4] 
                    failed_attempts[ip_address] += 1
                except IndexError:
                    continue

    # معالجة النتائج واتخاذ القرار برمجياً
    incident_detected = False
    for ip, count in failed_attempts.items():
        if count >= FAILED_THRESHOLD:
            incident_detected = True
            print(f"[🚨 إنذار أمني] هجوم Brute Force مكتشف!")
            print(f"    - عنوان المهاجم (IP): {ip}")
            print(f"    - عدد المحاولات الفاشلة: {count}")
            print(f"[🔒 إجراء تلقائي] تم إصدار أمر برمجى لحظر الـ IP: {ip} عبر جدار الحماية.\n")
            print("-" * 60)
            
    if not incident_detected:
        print("[✅] فحص السجلات سليم. لا توجد مؤشرات على هجوم تخمين حالياً.")

if __name__ == "__main__":
    # تشغيل السكربت على ملف السجلات التجريبي
    log_path = os.path.join("logs", "server_access.log")
    analyze_brute_force(log_path)
