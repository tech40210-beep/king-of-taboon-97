/**
 * ═══════════════════════════════════════════════════════════════════════════
 * ⚙️ إعدادات Frontend - موقع العملاء
 * ═══════════════════════════════════════════════════════════════════════════
 */

// ⚠️ هام: قم بتحديث هذا الرابط بعد رفع الباك اند على Render
// مثال: https://king-of-taboon-backend.onrender.com
const PRODUCTION_BACKEND_URL = 'https://taboon-serverp-2.onrender.com';

// دالة لتحديد رابط السيرفر تلقائياً
function getBackendUrl() {
    const host = window.location.hostname;
    const port = window.location.port;

    // ✅ التطوير المحلي: إذا كنا على localhost وليس على منفذ السيرفر
    if ((host === 'localhost' || host === '127.0.0.1') && port !== '3000') {
        return 'https://taboon-serverp-2.onrender.com';
    }

    // ✅ فتح الملف محلياً مباشرة (file://)
    if (window.location.protocol === 'file:') {
        return 'https://taboon-serverp-2.onrender.com';
    }

    // ✅ الإنتاج: إذا كان لدينا رابط سيرفر حقيقي
    if (PRODUCTION_BACKEND_URL && PRODUCTION_BACKEND_URL !== 'PUT_YOUR_RENDER_URL_HERE') {
        return PRODUCTION_BACKEND_URL;
    }

    // ✅ Fallback: استخدم نفس المصدر
    return window.location.origin;
}

const CONFIG = {
    // Backend URL
    BACKEND_URL: getBackendUrl(),
    
    // WebSocket Configuration
    WEBSOCKET_RECONNECT_DELAY: 5000,
    WEBSOCKET_MAX_RECONNECT_ATTEMPTS: 5,
    
    // Polling Configuration
    POLLING_INTERVAL: 3000, // 3 ثواني
    
    // Security Configuration
    MAX_MESSAGE_LENGTH: 500,
    MAX_MESSAGES_PER_MINUTE: 10,
    MAX_MESSAGES_PER_HOUR: 50,
    
    // Session Configuration
    SESSION_TIMEOUT: 30 * 60 * 1000, // 30 دقيقة
    
    // Chat Configuration
    MAX_CHAT_HISTORY: 50,
    DEBOUNCE_DELAY: 1000
};

// Export للاستخدام في الملفات الأخرى
if (typeof module !== 'undefined' && module.exports) {
    module.exports = CONFIG;
}
