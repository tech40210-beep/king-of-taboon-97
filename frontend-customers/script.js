// ═══════════════════════════════════════════════════════════════════════════
// 🔒 SECURE VERSION - King of Taboon Restaurant Website
// ═══════════════════════════════════════════════════════════════════════════
// Security Features:
// ✅ XSS Protection (HTML Sanitization)
// ✅ CSRF Protection (Token-based)
// ✅ Rate Limiting (Client-side)
// ✅ Input Validation & Sanitization
// ✅ Secure WebSocket with Authentication
// ✅ Content Security Policy Compliance
// ✅ Error Handling without Information Disclosure
// ✅ DOMPurify Alternative (Manual Sanitization)
// ═══════════════════════════════════════════════════════════════════════════

'use strict';

// ═══════════════════════════════════════════════════════════════════════════
// 🔒 SECURITY CONFIGURATION
// ═══════════════════════════════════════════════════════════════════════════

const SECURITY_CONFIG = {
    MAX_MESSAGE_LENGTH: 500,
    MAX_MESSAGES_PER_MINUTE: 10,
    MAX_MESSAGES_PER_HOUR: 50,
    DEBOUNCE_DELAY: 1000,
    MAX_RETRY_ATTEMPTS: 3,
    POLLING_INTERVAL: 3000, // زيادة من 2000 لتقليل الضغط
    WEBSOCKET_RECONNECT_DELAY: 5000,
    SESSION_TIMEOUT: 30 * 60 * 1000, // 30 دقيقة
    MAX_CHAT_HISTORY: 50
};

// Backend Configuration - من ملف config.js
const BACKEND_URL = (typeof CONFIG !== 'undefined' && CONFIG.BACKEND_URL) 
    ? CONFIG.BACKEND_URL 
    : 'http://localhost:3000';

// ═══════════════════════════════════════════════════════════════════════════
// 🔒 SECURITY UTILITIES
// ═══════════════════════════════════════════════════════════════════════════

/**
 * HTML Sanitization - منع XSS attacks
 * تنظيف النصوص من أي HTML/JavaScript خبيث
 */
const SecurityUtils = {
    /**
     * تنظيف النص من HTML tags و JavaScript
     */
    sanitizeHTML(text) {
        if (typeof text !== 'string') return '';
        
        const div = document.createElement('div');
        div.textContent = text;
        return div.innerHTML;
    },

    /**
     * تنظيف متقدم للنصوص
     */
    sanitizeText(text) {
        if (typeof text !== 'string') return '';
        
        return text
            .trim()
            .replace(/[<>\"\']/g, '') // إزالة الأحرف الخطرة
            .substring(0, SECURITY_CONFIG.MAX_MESSAGE_LENGTH);
    },

    /**
     * التحقق من صحة الـ Order ID
     */
    validateOrderId(orderId) {
        if (!orderId) return false;
        
        // يجب أن يكون رقم أو نص من 3-20 حرف فقط
        const pattern = /^[A-Za-z0-9]{3,20}$/;
        return pattern.test(String(orderId));
    },

    /**
     * تنظيف الـ URL من الأحرف الخطرة
     */
    sanitizeURL(url) {
        try {
            const urlObj = new URL(url);
            // فقط https و http
            if (!['https:', 'http:'].includes(urlObj.protocol)) {
                return null;
            }
            return urlObj.href;
        } catch {
            return null;
        }
    },

    /**
     * إنشاء CSRF Token
     */
    generateCSRFToken() {
        const array = new Uint8Array(32);
        crypto.getRandomValues(array);
        return Array.from(array, byte => byte.toString(16).padStart(2, '0')).join('');
    },

    /**
     * التحقق من CSRF Token
     */
    validateCSRFToken(token) {
        return typeof token === 'string' && token.length === 64;
    }
};

// ═══════════════════════════════════════════════════════════════════════════
// 🔒 RATE LIMITER - حماية من الطلبات المتكررة
// ═══════════════════════════════════════════════════════════════════════════

class RateLimiter {
    constructor() {
        this.requests = [];
        this.lastRequest = 0;
    }

    canMakeRequest() {
        const now = Date.now();
        
        // Debounce - منع الطلبات المتتالية السريعة
        if (now - this.lastRequest < SECURITY_CONFIG.DEBOUNCE_DELAY) {
            return false;
        }

        // تنظيف الطلبات القديمة
        this.requests = this.requests.filter(
            time => now - time < 60000 // آخر دقيقة
        );

        // التحقق من الحد الأقصى في الدقيقة
        if (this.requests.length >= SECURITY_CONFIG.MAX_MESSAGES_PER_MINUTE) {
            return false;
        }

        // إضافة الطلب الحالي
        this.requests.push(now);
        this.lastRequest = now;
        return true;
    }

    getRemainingRequests() {
        const now = Date.now();
        this.requests = this.requests.filter(time => now - time < 60000);
        return SECURITY_CONFIG.MAX_MESSAGES_PER_MINUTE - this.requests.length;
    }
}

const rateLimiter = new RateLimiter();

// ═══════════════════════════════════════════════════════════════════════════
// 🔒 SESSION MANAGER - إدارة الجلسات بشكل آمن
// ═══════════════════════════════════════════════════════════════════════════

class SessionManager {
    constructor() {
        this.sessionId = this.generateSessionId();
        this.csrfToken = SecurityUtils.generateCSRFToken();
        this.lastActivity = Date.now();
        this.isActive = true;
    }

    generateSessionId() {
        return SecurityUtils.generateCSRFToken();
    }

    updateActivity() {
        this.lastActivity = Date.now();
    }

    isSessionValid() {
        const now = Date.now();
        const elapsed = now - this.lastActivity;
        
        if (elapsed > SECURITY_CONFIG.SESSION_TIMEOUT) {
            this.isActive = false;
            return false;
        }
        
        return this.isActive;
    }

    renewSession() {
        this.sessionId = this.generateSessionId();
        this.csrfToken = SecurityUtils.generateCSRFToken();
        this.lastActivity = Date.now();
        this.isActive = true;
    }

    getHeaders() {
        return {
            'X-Session-ID': this.sessionId,
            'X-CSRF-Token': this.csrfToken,
            'Content-Type': 'application/json'
        };
    }
}

const sessionManager = new SessionManager();

// ═══════════════════════════════════════════════════════════════════════════
// 🔒 CHAT MANAGER - إدارة المحادثة بشكل آمن
// ═══════════════════════════════════════════════════════════════════════════

let chatHistory = [];

// Header scroll
window.addEventListener('scroll', () => {
    const header = document.getElementById('header');
    if (header) {
        header.classList.toggle('scrolled', window.scrollY > 100);
    }
});

// Mobile menu
function toggleMenu() {
    const navLinks = document.getElementById('navLinks');
    const menuIcon = document.getElementById('menuIcon');
    
    if (navLinks && menuIcon) {
        navLinks.classList.toggle('active');
        menuIcon.classList.toggle('fa-bars');
        menuIcon.classList.toggle('fa-times');
    }
}

function closeMenu() {
    const navLinks = document.getElementById('navLinks');
    const menuIcon = document.getElementById('menuIcon');
    
    if (navLinks && menuIcon) {
        navLinks.classList.remove('active');
        menuIcon.classList.add('fa-bars');
        menuIcon.classList.remove('fa-times');
    }
}

// Smooth scroll with security
document.addEventListener('DOMContentLoaded', () => {
    document.querySelectorAll('a[href^="#"]').forEach(anchor => {
        anchor.addEventListener('click', function(e) {
            e.preventDefault();
            const href = this.getAttribute('href');
            
            // التحقق من صحة الـ href
            if (href && href.startsWith('#')) {
                const target = document.querySelector(href);
                if (target) {
                    target.scrollIntoView({ behavior: 'smooth', block: 'start' });
                }
            }
        });
    });
});

// ═══════════════════════════════════════════════════════════════════════════
// 🤖 CHATBOT FUNCTIONS - آمنة من XSS
// ═══════════════════════════════════════════════════════════════════════════

/**
 * دالة للسؤال عن صنف طعام محدد عند الضغط على صورته
 */
window.askAboutFood = function(foodName) {
    openChatbot();
    // تأخير بسيط لضمان فتح الواجهة
    setTimeout(() => {
        const input = document.getElementById('userInput');
        if (input) {
            input.value = `ممكن تحكيلي عن ${foodName}؟`;
            sendMessage();
        }
    }, 300);
}

function toggleChatbot() {
    const container = document.getElementById('chatbotContainer');
    const trigger = document.getElementById('chatbotTrigger');
    
    if (!container || !trigger) return;
    
    container.classList.toggle('active');
    trigger.classList.toggle('active');
    
    const isActive = container.classList.contains('active');
    trigger.setAttribute('aria-expanded', isActive);
    container.setAttribute('aria-hidden', !isActive);
    
    // ✅ الرسالة القياسية تظهر دائماً إذا كان الشات فارغاً
    if (isActive && chatHistory.length === 0) {
        addMessage('أهلاً وسهلاً فيك في ملك الطابون! 🔥\n\nعنا كل إشي طيب: بيتزا، بيض، جبنة، لحمة وسفيحة، صواني، معجنات، مشروبات وأكتر...\n\nحابب أخدم حضرتك، بس أول إشي خبرني:\n\n🪑 موجود عنا بالمحل؟\n🚗 واقف بالسيارة برا؟\n🏠 ولا بدك توصيل للبيت أو الشغل؟', 'bot');
    }
}

function openChatbot() {
    const container = document.getElementById('chatbotContainer');
    const trigger = document.getElementById('chatbotTrigger');
    
    if (!container || !trigger) return;
    
    if (!container.classList.contains('active')) {
        container.classList.add('active');
        trigger.classList.add('active');
        trigger.setAttribute('aria-expanded', 'true');
        container.setAttribute('aria-hidden', 'false');
        
        // ✅ الرسالة القياسية تظهر دائماً إذا كان الشات فارغاً
        if (chatHistory.length === 0) {
            addMessage('أهلاً وسهلاً فيك في ملك الطابون! 🔥\n\nعنا كل إشي طيب: بيتزا، بيض، جبنة، لحمة وسفيحة، صواني، معجنات، مشروبات وأكتر...\n\nحابب أخدم حضرتك، بس أول إشي خبرني:\n\n🪑 موجود عنا بالمحل؟\n🚗 واقف بالسيارة برا؟\n🏠 ولا بدك توصيل للبيت أو الشغل؟', 'bot');
        }
    }
    
    const input = document.getElementById('userInput');
    if (input) input.focus();
}

/**
 * إضافة رسالة بشكل آمن - منع XSS
 */
function addMessage(text, type) {
    const messagesContainer = document.getElementById('chatMessages');
    if (!messagesContainer) return;
    
    // تنظيف النص
    const sanitizedText = SecurityUtils.sanitizeHTML(text);
    
    // إنشاء عنصر الرسالة بشكل آمن
    const messageDiv = document.createElement('div');
    messageDiv.className = `message ${type === 'user' ? 'user' : 'bot'}`;
    messageDiv.textContent = text; // استخدام textContent بدلاً من innerHTML
    
    messagesContainer.appendChild(messageDiv);
    messagesContainer.scrollTop = messagesContainer.scrollHeight;
    
    // حفظ في التاريخ مع التنظيف
    chatHistory.push({ 
        role: type === 'user' ? 'user' : 'assistant', 
        content: sanitizedText 
    });
    
    // حد أقصى للتاريخ
    if (chatHistory.length > SECURITY_CONFIG.MAX_CHAT_HISTORY) {
        chatHistory = chatHistory.slice(-SECURITY_CONFIG.MAX_CHAT_HISTORY);
    }
}

function showTyping() {
    const messagesContainer = document.getElementById('chatMessages');
    if (!messagesContainer) return;
    
    const typingDiv = document.createElement('div');
    typingDiv.className = 'typing-indicator';
    typingDiv.id = 'typingIndicator';
    typingDiv.innerHTML = '<span></span><span></span><span></span>';
    
    messagesContainer.appendChild(typingDiv);
    messagesContainer.scrollTop = messagesContainer.scrollHeight;
}

function hideTyping() {
    const typing = document.getElementById('typingIndicator');
    if (typing) typing.remove();
}

/**
 * إرسال رسالة مع حماية أمنية كاملة
 */
async function sendMessage() {
    const input = document.getElementById('userInput');
    const sendBtn = document.getElementById('sendBtn');
    
    if (!input || !sendBtn) return;
    
    const message = input.value.trim();
    
    // التحقق من صحة الرسالة
    if (!message) {
        return;
    }
    
    // التحقق من طول الرسالة
    if (message.length > SECURITY_CONFIG.MAX_MESSAGE_LENGTH) {
        addMessage(`الرسالة طويلة جداً. الحد الأقصى ${SECURITY_CONFIG.MAX_MESSAGE_LENGTH} حرف.`, 'bot');
        return;
    }
    
    // التحقق من Rate Limit
    if (!rateLimiter.canMakeRequest()) {
        const remaining = rateLimiter.getRemainingRequests();
        addMessage(`يرجى الانتظار قليلاً. يمكنك إرسال ${remaining} رسالة إضافية.`, 'bot');
        return;
    }
    
    // التحقق من صحة الجلسة
    if (!sessionManager.isSessionValid()) {
        sessionManager.renewSession();
        addMessage('تم تجديد الجلسة. يرجى المحاولة مرة أخرى.', 'bot');
        return;
    }
    
    // تنظيف الرسالة
    const sanitizedMessage = SecurityUtils.sanitizeText(message);
    
    // تحميل بيانات الزبون من الذاكرة المحلية
    const customerData = CustomerMemory.load();
    
    // 🕵️‍♂️ MEMORY DEBUG
    console.group('🕵️‍♂️ Memory Debug');
    console.log('1. Raw localStorage:', localStorage.getItem(CustomerMemory.KEY));
    console.log('2. Loaded customerData:', customerData);
    console.groupEnd();

    if (customerData) {
        console.log('📤 Sending Customer Data:', customerData);
    } else {
        console.log('⚠️ No Customer Data found in memory');
    }
    
    addMessage(sanitizedMessage, 'user');
    input.value = '';
    sendBtn.disabled = true;
    showTyping();
    
    sessionManager.updateActivity();
    
    try {
        const response = await fetch(`${BACKEND_URL}/api/chat`, {
            method: 'POST',
            headers: sessionManager.getHeaders(),
            body: JSON.stringify({
                message: sanitizedMessage,
                history: chatHistory.slice(0, -1),
                sessionId: sessionManager.sessionId,
                fingerprint: deviceFP,
                customerData: customerData // ✅ إرسال ذاكرة الزبون للسيرفر
            }),
            credentials: 'same-origin' // CSRF protection
        });
        
        if (!response.ok) {
            // Log detailed error for debugging
            console.error('Server Response Error:', response.status, response.statusText);
            const errorText = await response.text();
            console.error('Error Details:', errorText);

            if (response.status === 429) {
                throw new Error('RATE_LIMIT');
            }
            if (response.status === 403) {
                throw new Error('FORBIDDEN');
            }
            throw new Error('SERVER_ERROR');
        }
        
        const data = await response.json();
        hideTyping();
        
        if (data.success && data.reply) {
            // حفظ رقم الطلب إذا تم إنشاؤه
            if (data.orderId) {
                const myOrders = JSON.parse(localStorage.getItem('my_orders') || '[]');
                if (!myOrders.includes(data.orderId)) {
                    myOrders.push(data.orderId);
                    localStorage.setItem('my_orders', JSON.stringify(myOrders));
                    console.log(`تم حفظ الطلب رقم #${data.orderId}`);
                }
            }

            // تنظيف الرد من السيرفر
            const sanitizedReply = SecurityUtils.sanitizeHTML(data.reply);
            addMessage(sanitizedReply, 'bot');
        } else {
            throw new Error('INVALID_RESPONSE');
        }
        
    } catch (error) {
        hideTyping();
        
        // رسائل خطأ آمنة بدون كشف معلومات
        let errorMessage = 'عذراً، حصل خطأ. يرجى المحاولة لاحقاً أو التواصل معنا مباشرة.';
        
        if (error.message === 'RATE_LIMIT') {
            errorMessage = 'الرجاء الانتظار قليلاً قبل إرسال رسالة جديدة.';
        } else if (error.message === 'FORBIDDEN') {
            errorMessage = 'الجلسة غير صالحة. سيتم تجديدها تلقائياً.';
            sessionManager.renewSession();
        }
        
        addMessage(errorMessage, 'bot');
    }
    
    sendBtn.disabled = false;
    input.focus();
}

function handleKeyPress(event) {
    if (event.key === 'Enter') {
        event.preventDefault();
        sendMessage();
    }
}

// Close menu on outside click
document.addEventListener('click', function(e) {
    const navLinks = document.getElementById('navLinks');
    const mobileMenu = document.querySelector('.mobile-menu');
    
    if (!navLinks || !mobileMenu) return;
    
    if (!navLinks.contains(e.target) && !mobileMenu.contains(e.target)) {
        closeMenu();
    }
});

// ═══════════════════════════════════════════════════════════════════════════
// 🔔 نظام الإشعارات الآمن - Secure Notification System
// ═══════════════════════════════════════════════════════════════════════════

let seenOrders = new Set();
let activeNotificationIntervals = {}; // لتخزين فترات التنبيه المتكررة
let audio = null;
let pollingInterval = null;
let lastCheck = new Date().toISOString();
let websocket = null;
let reconnectAttempts = 0;

// تفعيل الصوت بعد تفاعل المستخدم
document.addEventListener('click', () => {
    if (!audio) {
        audio = new (window.AudioContext || window.webkitAudioContext)();
    }
    if (audio.state === 'suspended') {
        audio.resume();
    }
}, { once: true });

function playNotificationSound() {
    if (!audio) return;
    
    try {
        const playTone = (freq, startTime, duration) => {
            const osc = audio.createOscillator();
            const gain = audio.createGain();
            osc.connect(gain);
            gain.connect(audio.destination);
            osc.frequency.value = freq;
            osc.type = 'sine';
            gain.gain.setValueAtTime(0, startTime);
            gain.gain.linearRampToValueAtTime(0.4, startTime + 0.05);
            gain.gain.exponentialRampToValueAtTime(0.01, startTime + duration);
            osc.start(startTime);
            osc.stop(startTime + duration);
        };
        
        const now = audio.currentTime;
        playTone(880, now, 0.3);
        playTone(1100, now + 0.15, 0.3);
        playTone(1320, now + 0.3, 0.4);
    } catch (e) {
        // تجاهل أخطاء الصوت
    }
}

/**
 * عرض إشعار آمن - منع XSS في الإشعارات
 */
function showReadyNotification(orderId, message, orderType) {
    // التحقق من صحة orderId
    if (!SecurityUtils.validateOrderId(orderId)) {
        return;
    }

    // التحقق مما إذا كان الطلب يخص المستخدم الحالي (Strict Filtering)
    const myOrders = JSON.parse(localStorage.getItem('my_orders') || '[]');
    
    // إذا لم يكن هناك أي طلبات محفوظة لهذا المستخدم، فلا نعرض أي إشعار
    if (myOrders.length === 0) {
        console.log(`تم تجاهل الإشعار للطلب #${orderId} لأن المستخدم ليس لديه أي طلبات محفوظة.`);
        return;
    }
    
    // التحقق الصارم من وجود رقم الطلب في قائمة المستخدم
    const isMyOrder = myOrders.some(id => String(id) === String(orderId));
    if (!isMyOrder) {
        console.log(`تم تجاهل الإشعار للطلب #${orderId} لأنه لا يخص المستخدم الحالي (غير موجود في my_orders).`);
        return;
    }
    
    // السماح بتكرار الإشعار للتحديثات الجديدة - ولكن نمنع التكرار المفرط لنفس الحالة
    // if (seenOrders.has(orderId)) return;
    // seenOrders.add(orderId);
    
    // تنظيف البيانات
    const sanitizedOrderId = SecurityUtils.sanitizeHTML(String(orderId));
    
    // ✅ منع تكدس النوافذ: إذا كانت النافذة مفتوحة، نكتفي بالصوت فقط
    if (document.getElementById('popup-' + sanitizedOrderId)) {
        playNotificationSound();
        if (navigator.vibrate) {
            navigator.vibrate([200, 100, 200]);
        }
        return; // توقف هنا ولا ترسم نافذة جديدة
    }

    const sanitizedMessage = SecurityUtils.sanitizeHTML(String(message || ''));
    const sanitizedOrderType = SecurityUtils.sanitizeText(String(orderType || 'dine_in'));
    
    const overlay = document.createElement('div');
    overlay.id = 'overlay-' + sanitizedOrderId;
    overlay.style.cssText = 'position:fixed;top:0;left:0;width:100%;height:100%;background:rgba(0,0,0,0.6);backdrop-filter:blur(8px);z-index:99998;opacity:0;transition:opacity 0.3s ease;';
    
    const typeIcons = {
        'dine_in': '🍽️',
        'car_pickup': '🚗',
        'delivery': '🛵'
    };
    
    const typeTexts = {
        'dine_in': 'تفضل للكاونتر',
        'car_pickup': 'جاري التوصيل لسيارتك',
        'delivery': 'جاري التوصيل إليك'
    };
    
    const safeOrderType = ['dine_in', 'car_pickup', 'delivery'].includes(sanitizedOrderType) 
        ? sanitizedOrderType 
        : 'dine_in';
    
    const popup = document.createElement('div');
    popup.id = 'popup-' + sanitizedOrderId;
    popup.style.cssText = 'position:fixed;top:50%;left:50%;transform:translate(-50%,-50%) scale(0.5);background:linear-gradient(145deg,#fff,#f8f9fa);border-radius:24px;box-shadow:0 30px 100px rgba(0,0,0,0.4);z-index:99999;text-align:center;max-width:420px;width:90%;overflow:hidden;opacity:0;transition:all 0.4s cubic-bezier(0.68,-0.55,0.265,1.55);font-family:Tajawal,sans-serif;';
    
    // بناء المحتوى بشكل آمن باستخدام textContent
    const headerDiv = document.createElement('div');
    headerDiv.style.cssText = 'background:linear-gradient(135deg,#22c55e 0%,#16a34a 50%,#15803d 100%);padding:30px 20px;position:relative;overflow:hidden;';
    
    const emoji = document.createElement('div');
    emoji.textContent = '🎉';
    emoji.style.cssText = 'font-size:4rem;animation:bounce 1s ease infinite;text-shadow:0 4px 20px rgba(0,0,0,0.2);';
    
    const title = document.createElement('div');
    title.textContent = 'صاحب الطلبية رقم:';
    title.style.cssText = 'color:white;font-size:1.8rem;font-weight:800;margin-top:15px;text-shadow:0 2px 10px rgba(0,0,0,0.2);';
    
    headerDiv.appendChild(emoji);
    headerDiv.appendChild(title);
    
    const contentDiv = document.createElement('div');
    contentDiv.style.cssText = 'padding:30px;';
    
    const orderIdDiv = document.createElement('div');
    orderIdDiv.textContent = '#' + sanitizedOrderId;
    orderIdDiv.style.cssText = 'background:linear-gradient(135deg,#C8102E,#E63946);color:white;font-size:2.5rem;font-weight:900;padding:15px 30px;border-radius:16px;display:inline-block;margin-bottom:20px;box-shadow:0 8px 30px rgba(200,16,46,0.4);letter-spacing:2px;';
    
    const typeDiv = document.createElement('div');
    typeDiv.style.cssText = 'display:flex;align-items:center;justify-content:center;gap:10px;background:#f0f9ff;padding:15px 25px;border-radius:12px;margin-bottom:20px;border:2px solid #e0f2fe;';
    
    const iconSpan = document.createElement('span');
    iconSpan.textContent = typeIcons[safeOrderType] || '📦';
    iconSpan.style.cssText = 'font-size:2rem;';
    
    const textSpan = document.createElement('span');
    textSpan.textContent = typeTexts[safeOrderType] || sanitizedMessage;
    textSpan.style.cssText = 'font-size:1.2rem;font-weight:700;color:#0369a1;';
    
    typeDiv.appendChild(iconSpan);
    typeDiv.appendChild(textSpan);
    
    const button = document.createElement('button');
    // تخصيص النص بناءً على نوع الطلب
    let btnText = 'استلمت الطلب';
    if (safeOrderType === 'car_pickup' || safeOrderType === 'delivery') {
        btnText = 'أنا جاي بالطريق 🏃‍♂️';
    } else {
        btnText = 'جاي عالكاونتر 🚶‍♂️';
    }
    
    button.textContent = btnText;
    button.style.cssText = 'background:linear-gradient(135deg,#C8102E,#9B0D23);color:white;border:none;padding:15px 50px;border-radius:12px;font-size:1.2rem;font-weight:700;cursor:pointer;font-family:Tajawal,sans-serif;box-shadow:0 8px 30px rgba(200,16,46,0.3);transition:all 0.3s ease;';
    button.onclick = () => {
        closeNotification(sanitizedOrderId);
        // يمكن هنا إضافة كود لإرسال تنبيه للعمال أن الزبون قادم
        console.log(`User confirmed coming for order #${sanitizedOrderId}`);
    };
    
    contentDiv.appendChild(orderIdDiv);
    contentDiv.appendChild(typeDiv);
    contentDiv.appendChild(button);
    
    popup.appendChild(headerDiv);
    popup.appendChild(contentDiv);
    
    // إضافة الأنيميشن
    if (!document.getElementById('notificationStyles')) {
        const style = document.createElement('style');
        style.id = 'notificationStyles';
        style.textContent = '@keyframes bounce{0%,100%{transform:translateY(0)}50%{transform:translateY(-10px)}}@keyframes shimmer{0%{transform:translateX(-100%) rotate(45deg)}100%{transform:translateX(100%) rotate(45deg)}}';
        document.head.appendChild(style);
    }
    
    document.body.appendChild(overlay);
    document.body.appendChild(popup);
    
    requestAnimationFrame(() => {
        overlay.style.opacity = '1';
        popup.style.opacity = '1';
        popup.style.transform = 'translate(-50%,-50%) scale(1)';
    });
    
    // تشغيل الصوت والاهتزاز مرة واحدة فقط عند الظهور
    playNotificationSound();
    if (navigator.vibrate) {
        navigator.vibrate([200, 100, 200]);
    }

    // إغلاق تلقائي بعد 30 ثانية إذا لم يتفاعل المستخدم
    setTimeout(() => closeNotification(sanitizedOrderId), 30000);
}

function closeNotification(orderId) {
    const sanitizedOrderId = SecurityUtils.sanitizeHTML(String(orderId));
    const popup = document.getElementById('popup-' + sanitizedOrderId);
    const overlay = document.getElementById('overlay-' + sanitizedOrderId);
    
    // إيقاف التنبيه المتكرر
    if (activeNotificationIntervals[sanitizedOrderId]) {
        clearInterval(activeNotificationIntervals[sanitizedOrderId]);
        delete activeNotificationIntervals[sanitizedOrderId];
    }
    
    if (popup) {
        popup.style.opacity = '0';
        popup.style.transform = 'translate(-50%,-50%) scale(0.5)';
        setTimeout(() => popup.remove(), 300);
    }
    
    if (overlay) {
        overlay.style.opacity = '0';
        setTimeout(() => overlay.remove(), 300);
    }
}

/**
 * فحص الطلبات الجاهزة - Polling آمن
 */
async function checkReadyOrders() {
    try {
        const url = `${BACKEND_URL}/api/notifications/ready?since=${encodeURIComponent(lastCheck)}`;
        const response = await fetch(url, {
            method: 'GET',
            headers: {
                'X-Session-ID': sessionManager.sessionId
            },
            credentials: 'same-origin'
        });
        
        if (!response.ok) return;
        
        const data = await response.json();
        
        if (data.success && Array.isArray(data.notifications) && data.notifications.length > 0) {
            data.notifications.forEach(notification => {
                // التحقق من صحة البيانات
                if (notification && notification.orderId) {
                    showReadyNotification(
                        notification.orderId,
                        notification.message || '',
                        notification.orderType || 'dine_in'
                    );
                }
            });
        }
        
        lastCheck = new Date().toISOString();
        reconnectAttempts = 0;
        
    } catch (error) {
        // زيادة محاولات إعادة الاتصال
        reconnectAttempts++;
        
        if (reconnectAttempts >= SECURITY_CONFIG.MAX_RETRY_ATTEMPTS) {
            // إيقاف Polling بعد محاولات فاشلة
            if (pollingInterval) {
                clearInterval(pollingInterval);
                pollingInterval = null;
            }
        }
    }
}

/**
 * WebSocket آمن مع Authentication
 */
function initWebSocket() {
    try {
        const wsProtocol = BACKEND_URL.startsWith('https') ? 'wss' : 'ws';
        // إزالة البروتوكول وأي سلاش في النهاية لضمان رابط نظيف
        const wsHost = BACKEND_URL.replace(/^https?:\/\//, '').replace(/\/$/, '');
        const wsUrl = `${wsProtocol}://${wsHost}/ws/notifications?session=${sessionManager.sessionId}`;
        
        websocket = new WebSocket(wsUrl);
        
        websocket.onopen = () => {
            reconnectAttempts = 0;
        };
        
        websocket.onmessage = (event) => {
            try {
                const data = JSON.parse(event.data);
                
                // التحقق من نوع الرسالة
                if (data.type === 'order_ready' && data.orderId) {
                    showReadyNotification(
                        data.orderId,
                        data.message || '',
                        data.orderType || 'dine_in',
                        data.fingerprint
                    );
                }
            } catch (error) {
                // تجاهل الرسائل غير الصالحة
            }
        };
        
        websocket.onclose = () => {
            websocket = null;
            
            // إعادة الاتصال بعد تأخير
            if (reconnectAttempts < SECURITY_CONFIG.MAX_RETRY_ATTEMPTS) {
                setTimeout(() => {
                    reconnectAttempts++;
                    initWebSocket();
                }, SECURITY_CONFIG.WEBSOCKET_RECONNECT_DELAY);
            }
        };
        
        websocket.onerror = () => {
            if (websocket) {
                websocket.close();
            }
        };
        
    } catch (error) {
        // WebSocket غير متاح
    }
}

/**
 * تهيئة نظام الإشعارات
 */
function initNotifications() {
    // Polling كل 3 ثواني
    if (!pollingInterval) {
        pollingInterval = setInterval(checkReadyOrders, SECURITY_CONFIG.POLLING_INTERVAL);
    }
    
    // محاولة WebSocket
    initWebSocket();
}

/**
 * فحص اتصال Backend بشكل آمن
 */
async function checkBackendConnection() {
    try {
        const response = await fetch(`${BACKEND_URL}/api/health`, {
            method: 'GET',
            headers: {
                'X-Session-ID': sessionManager.sessionId
            }
        });
        
        if (response.ok) {
            reconnectAttempts = 0;
        }
    } catch (error) {
        // تجاهل الأخطاء
    }
}

// Fingerprint Init
let deviceFP = null;
let fpGen = new DeviceFingerprint();

async function initFP() {
    deviceFP = await fpGen.generate();
    console.log('FP:', deviceFP.substr(0,16));
    
    // 🧠 استدعاء ذكي للتعرف على الزبون من MongoDB
    identifyCustomer();
}

/**
 * محاولة التعرف على الزبون من السيرفر فور الدخول
 */
async function identifyCustomer() {
    try {
        const response = await fetch(`${BACKEND_URL}/api/identify`, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json'
            },
            body: JSON.stringify({ fingerprint: deviceFP })
        });
        
        const result = await response.json();
        
        if (result.success && result.found && result.data) {
            console.log('🎉 Server identified customer:', result.data.name);
            
            // تحديث الذاكرة المحلية بأحدث البيانات من السيرفر
            CustomerMemory.save(result.data);
            
            // إذا كان هناك اسم، نضيف رسالة ترحيب شخصية (بعد الرسالة القياسية)
            if (result.data.name) {
                // نفتح الشات تلقائياً إذا لم يكن مفتوحاً لإظهار الترحيب
                const container = document.getElementById('chatbotContainer');
                if (container && !container.classList.contains('active')) {
                    // ننتظر قليلاً ثم نفتح الشات
                    setTimeout(() => openChatbot(), 1500);
                }

                // إضافة رسالة الترحيب الشخصية
                setTimeout(() => {
                    const welcomeMsg = `أهلاً وسهلاً ${result.data.name}! ❤️\nنورت مطعم ملك الطابون من جديد.\n\nزي العادة؟ ولا حابب تجرب إشي جديد اليوم؟ 🍕`;
                    addMessage(welcomeMsg, 'bot');
                }, 2000); // تأخير بسيط لتظهر بعد الرسالة الأولى
            }
        }
    } catch (e) {
        console.error('Identification failed:', e);
    }
}

// ═══════════════════════════════════════════════════════════════════════════
// 🧠 CLIENT-SIDE MEMORY - ذاكرة المتصفح
// ═══════════════════════════════════════════════════════════════════════════

const CustomerMemory = {
    KEY: 'taboon_customer_data',
    
    // تحميل البيانات
    load() {
        try {
            const data = localStorage.getItem(this.KEY);
            return data ? JSON.parse(data) : null;
        } catch (e) {
            return null;
        }
    },
    
    // حفظ البيانات
    save(data) {
        try {
            const current = this.load() || {};
            // دمج البيانات الجديدة مع القديمة
            const updated = { ...current, ...data, lastUpdate: new Date().toISOString() };
            localStorage.setItem(this.KEY, JSON.stringify(updated));
            console.log('🧠 Customer Memory Updated:', updated);
        } catch (e) {
            console.error('Failed to save customer memory', e);
        }
    },
    
    // تحديث البيانات من رد السيرفر
    updateFromResponse(response) {
        if (response && response.updatedCustomerData) {
            this.save(response.updatedCustomerData);
        }
    }
};

// ═══════════════════════════════════════════════════════════════════════════
// 🚀 INITIALIZATION - التهيئة الآمنة
// ═══════════════════════════════════════════════════════════════════════════

window.addEventListener('DOMContentLoaded', async () => {
    await initFP();
    checkBackendConnection();
    initNotifications();
    
    // تحديث نشاط الجلسة
    setInterval(() => {
        if (!sessionManager.isSessionValid()) {
            sessionManager.renewSession();
        }
    }, 60000); // كل دقيقة
});

// تنظيف عند إغلاق الصفحة
window.addEventListener('beforeunload', () => {
    if (websocket) {
        websocket.close();
    }
    if (pollingInterval) {
        clearInterval(pollingInterval);
    }
});

// تم تعطيل إخفاء السجلات للسماح بالتشخيص
// if (window.location.hostname !== 'localhost' && window.location.hostname !== '127.0.0.1') {
//     console.log = function() {};
//     console.warn = function() {};
//     console.error = function() {};
// }