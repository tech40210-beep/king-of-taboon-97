class DeviceFingerprint {
    async generate() {
        try {
            const data = {
                ua: navigator.userAgent,
                lang: navigator.language,
                screen: `${screen.width}x${screen.height}`,
                tz: new Date().getTimezoneOffset(),
                canvas: await this.getCanvas()
            };
            
            const str = JSON.stringify(data);
            const hash = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(str));
            const fp = Array.from(new Uint8Array(hash)).map(b => b.toString(16).padStart(2,'0')).join('');
            
            localStorage.setItem('device_fp', fp);
            return fp;
        } catch(e) {
            console.warn('Fingerprint generation failed, using fallback:', e);
            let fp = localStorage.getItem('device_fp');
            if (!fp) {
                fp = 'fp-' + Date.now() + '-' + Math.random().toString(36).substr(2,9);
                localStorage.setItem('device_fp', fp);
            }
            return fp;
        }
    }
    
    async getCanvas() {
        try {
            const c = document.createElement('canvas');
            const ctx = c.getContext('2d');
            ctx.textBaseline = 'top';
            ctx.font = '14px Arial';
            ctx.fillText('Taboon', 2, 2);
            return c.toDataURL();
        } catch(e) {
            return 'no-canvas';
        }
    }
}
