class TBoxVault {
    constructor() {
        this.currentPin = null;
        this.isDecoyMode = false;
        this.failedAttempts = 0;
        this.maxAttempts = 5;
        this.lockoutTime = 5 * 60 * 1000; // 5 minutes
        
        this.algorithm = { name: 'AES-GCM', length: 256 };
        this.derivationParams = {
            name: 'PBKDF2',
            hash: 'SHA-256',
            iterations: 100000
        };

        this.translations = {
            en: {
                appTitle: "T-Box Vault",
                appSubtitle: "Secure File Storage",
                enterPin: "Enter PIN",
                useBiometric: "Use Biometric",
                firstTimeHint: "First time? Enter any 6-digit PIN to set up",
                noFiles: "No files yet",
                addFirstFile: "Add your first file to secure it with encryption",
                addFile: "Add File",
                settings: "Settings",
                security: "Security",
                changePin: "Change PIN",
                setDecoyPin: "Set Decoy PIN",
                enableBiometric: "Enable Biometric",
                wipeOnFail: "Wipe data after 5 failed attempts",
                backup: "Backup",
                exportBackup: "Export Backup",
                importBackup: "Import Backup",
                appearance: "Appearance",
                language: "Language",
                dangerZone: "Danger Zone",
                wipeAllData: "Wipe All Data",
                change: "Change",
                configure: "Configure",
                export: "Export",
                import: "Import",
                cancel: "Cancel",
                confirm: "Confirm",
                newPin: "New PIN",
                confirmPin: "Confirm PIN",
                processing: "Processing...",
                encryptingFile: "Encrypting file...",
                decryptingFile: "Decrypting file...",
                fileEncrypted: "File encrypted and stored securely",
                fileDecrypted: "File decrypted successfully",
                invalidPin: "Invalid PIN",
                pinsNotMatch: "PINs do not match",
                setupComplete: "PIN setup complete",
                decoySet: "Decoy PIN set successfully",
                biometricNotSupported: "Biometric authentication not supported",
                exportSuccess: "Backup exported successfully",
                importSuccess: "Backup imported successfully",
                wipeConfirm: "Are you sure you want to wipe all data? This action cannot be undone.",
                dataWiped: "All data has been wiped"
            },
            ar: {
                appTitle: "T-Box Vault",
                appSubtitle: "تخزين الملفات الآمن",
                enterPin: "أدخل الرمز السري",
                useBiometric: "استخدام البصمة",
                firstTimeHint: "أول مرة؟ أدخل أي رمز سري مكون من 6 أرقام للإعداد",
                noFiles: "لا توجد ملفات بعد",
                addFirstFile: "أضف ملفك الأول لتأمينه بالتشفير",
                addFile: "إضافة ملف",
                settings: "الإعدادات",
                security: "الأمان",
                changePin: "تغيير الرمز السري",
                setDecoyPin: "تعيين رمز سري وهمي",
                enableBiometric: "تفعيل البصمة",
                wipeOnFail: "مسح البيانات بعد 5 محاولات فاشلة",
                backup: "النسخ الاحتياطي",
                exportBackup: "تصدير النسخة الاحتياطية",
                importBackup: "استيراد النسخة الاحتياطية",
                appearance: "المظهر",
                language: "اللغة",
                dangerZone: "منطقة الخطر",
                wipeAllData: "مسح جميع البيانات",
                change: "تغيير",
                configure: "تهيئة",
                export: "تصدير",
                import: "استيراد",
                cancel: "إلغاء",
                confirm: "تأكيد",
                newPin: "الرمز السري الجديد",
                confirmPin: "تأكيد الرمز السري",
                processing: "جاري المعالجة...",
                encryptingFile: "جاري تشفير الملف...",
                decryptingFile: "جاري فك تشفير الملف...",
                fileEncrypted: "تم تشفير الملف وتخزينه بأمان",
                fileDecrypted: "تم فك تشفير الملف بنجاح",
                invalidPin: "الرمز السري غير صحيح",
                pinsNotMatch: "الرموز السرية غير متطابقة",
                setupComplete: "تم إعداد الرمز السري بنجاح",
                decoySet: "تم تعيين الرمز السري الوهمي بنجاح",
                biometricNotSupported: "المصادقة البيومترية غير مدعومة",
                exportSuccess: "تم تصدير النسخة الاحتياطية بنجاح",
                importSuccess: "تم استيراد النسخة الاحتياطية بنجاح",
                wipeConfirm: "هل أنت متأكد أنك تريد مسح جميع البيانات؟ لا يمكن التراجع عن هذا الإجراء.",
                dataWiped: "تم مسح جميع البيانات"
            }
        };

        this.currentLang = 'en';
        this.init();
    }

    async init() {
        try {
            await this.initDatabase();
            this.setupEventListeners();
            this.checkFirstRun();
            
            // Show splash screen for 2 seconds
            setTimeout(() => {
                const hasPin = localStorage.getItem('pinHash');
                this.showScreen(hasPin ? 'login' : 'login');
            }, 2000);

        } catch (error) {
            this.showError('Failed to initialize app: ' + error.message);
        }
    }

    async initDatabase() {
        return new Promise((resolve, reject) => {
            const request = indexedDB.open('TBoxVault', 1);

            request.onerror = () => reject(request.error);
            request.onsuccess = () => {
                this.db = request.result;
                resolve(this.db);
            };

            request.onupgradeneeded = (event) => {
                const db = event.target.result;
                
                if (!db.objectStoreNames.contains('files')) {
                    const filesStore = db.createObjectStore('files', { keyPath: 'id', autoIncrement: true });
                    filesStore.createIndex('name', 'name', { unique: false });
                    filesStore.createIndex('type', 'type', { unique: false });
                }

                if (!db.objectStoreNames.contains('settings')) {
                    db.createObjectStore('settings', { keyPath: 'key' });
                }

                if (!db.objectStoreNames.contains('decoyFiles')) {
                    db.createObjectStore('decoyFiles', { keyPath: 'id', autoIncrement: true });
                }
            };
        });
    }

    checkFirstRun() {
        const hasPin = localStorage.getItem('pinHash');
        if (!hasPin) {
            document.querySelector('.setup-hint').style.display = 'block';
        }
    }

    setupEventListeners() {
        // PIN input handling
        document.getElementById('pin-input').addEventListener('input', (e) => {
            this.handlePinInput(e.target.value);
        });

        // File operations
        document.getElementById('add-file-btn').addEventListener('click', () => {
            document.getElementById('file-input').click();
        });

        document.getElementById('add-first-file').addEventListener('click', () => {
            document.getElementById('file-input').click();
        });

        document.getElementById('file-input').addEventListener('change', (e) => {
            this.handleFileUpload(e.target.files);
        });

        // Navigation
        document.getElementById('settings-btn').addEventListener('click', () => {
            this.showScreen('settings');
            this.loadSettings();
        });

        document.getElementById('back-btn').addEventListener('click', () => {
            this.showScreen('vault');
        });

        // Language
        document.getElementById('lang-en').addEventListener('click', () => {
            this.changeLanguage('en');
        });

        document.getElementById('lang-ar').addEventListener('click', () => {
            this.changeLanguage('ar');
        });

        document.getElementById('language-select').addEventListener('change', (e) => {
            this.changeLanguage(e.target.value);
        });

        // Settings
        document.getElementById('change-pin-btn').addEventListener('click', () => {
            this.showChangePinModal();
        });

        document.getElementById('set-decoy-btn').addEventListener('click', () => {
            this.showDecoyPinModal();
        });

        document.getElementById('wipe-data').addEventListener('click', () => {
            this.wipeAllData();
        });

        document.getElementById('export-backup').addEventListener('click', () => {
            this.exportBackup();
        });

        document.getElementById('import-backup-btn').addEventListener('click', () => {
            document.getElementById('import-backup').click();
        });

        document.getElementById('import-backup').addEventListener('change', (e) => {
            this.importBackup(e.target.files[0]);
        });

        // Modal handlers
        document.getElementById('cancel-pin-change').addEventListener('click', () => {
            this.hideModal('change-pin-modal');
        });

        document.getElementById('confirm-pin-change').addEventListener('click', () => {
            this.confirmPinChange();
        });

        // Biometric
        document.getElementById('biometric-btn').addEventListener('click', () => {
            this.handleBiometricAuth();
        });
    }

    async handlePinInput(pin) {
        if (pin.length === 6) {
            try {
                // Check if first time setup
                const hasPin = localStorage.getItem('pinHash');
                if (!hasPin) {
                    await this.setPin(pin);
                    this.showSuccess(this.t('setupComplete'));
                    this.currentPin = pin;
                    this.showScreen('vault');
                    return;
                }

                // Check lockout
                if (this.isLockedOut()) {
                    throw new Error('Account locked. Try again later.');
                }

                // Check decoy PIN
                const decoyPin = localStorage.getItem('decoyPin');
                if (decoyPin && pin === decoyPin) {
                    this.currentPin = pin;
                    this.isDecoyMode = true;
                    await this.loadVaultFiles();
                    this.showScreen('vault');
                    return;
                }

                // Validate main PIN
                const inputHash = await this.hashPin(pin);
                const storedHash = localStorage.getItem('pinHash');
                
                if (inputHash === storedHash) {
                    this.failedAttempts = 0;
                    this.currentPin = pin;
                    this.isDecoyMode = false;
                    await this.loadVaultFiles();
                    this.showScreen('vault');
                } else {
                    this.failedAttempts++;
                    if (this.failedAttempts >= this.maxAttempts) {
                        await this.handleLockout();
                        throw new Error('Too many failed attempts. Account locked.');
                    }
                    throw new Error(this.t('invalidPin') + ` (${this.maxAttempts - this.failedAttempts} ${this.t('attemptsLeft')})`);
                }

            } catch (error) {
                this.showLoginError(error.message);
                document.getElementById('pin-input').value = '';
                this.updatePinDots(0);
            }
        } else {
            this.updatePinDots(pin.length);
        }
    }

    updatePinDots(length) {
        const dots = document.querySelectorAll('.pin-dots .dot');
        dots.forEach((dot, index) => {
            dot.classList.toggle('filled', index < length);
        });
    }

    async setPin(pin) {
        const pinHash = await this.hashPin(pin);
        localStorage.setItem('pinHash', pinHash);
        this.failedAttempts = 0;
    }

    async setDecoyPin(decoyPin) {
        localStorage.setItem('decoyPin', decoyPin);
    }

    async hashPin(pin) {
        const encoder = new TextEncoder();
        const data = encoder.encode(pin);
        const hash = await crypto.subtle.digest('SHA-256', data);
        return Array.from(new Uint8Array(hash)).map(b => b.toString(16).padStart(2, '0')).join('');
    }

    isLockedOut() {
        const lockoutUntil = localStorage.getItem('lockoutUntil');
        return lockoutUntil && Date.now() < parseInt(lockoutUntil);
    }

    async handleLockout() {
        const lockoutUntil = Date.now() + this.lockoutTime;
        localStorage.setItem('lockoutUntil', lockoutUntil.toString());
        
        const wipeOnFail = localStorage.getItem('wipeOnFail') === 'true';
        if (wipeOnFail) {
            await this.wipeAllData(true);
        }
    }

    async handleFileUpload(files) {
        for (let file of files) {
            try {
                this.showLoading(this.t('encryptingFile'));
                
                const encryptedFile = await this.encryptFile(file, this.currentPin);
                await this.saveFile(encryptedFile, this.isDecoyMode);
                
                await this.loadVaultFiles();
                this.hideLoading();
                this.showSuccess(this.t('fileEncrypted'));
                
            } catch (error) {
                this.hideLoading();
                this.showError(`Failed to encrypt ${file.name}: ${error.message}`);
            }
        }
    }

    async encryptFile(file, pin) {
        try {
            const salt = crypto.getRandomValues(new Uint8Array(16));
            const iv = crypto.getRandomValues(new Uint8Array(12));
            
            const key = await this.deriveKey(pin, salt);
            const fileBuffer = await file.arrayBuffer();
            
            const encrypted = await crypto.subtle.encrypt(
                { name: 'AES-GCM', iv: iv },
                key,
                fileBuffer
            );

            // Strip metadata for images
            let cleanedFile = file;
            if (file.type.startsWith('image/')) {
                cleanedFile = await this.stripMetadata(file);
            }

            return {
                encryptedData: new Uint8Array(encrypted),
                salt: salt,
                iv: iv,
                name: file.name,
                type: file.type,
                size: file.size,
                lastModified: file.lastModified,
                uploadedAt: new Date().toISOString()
            };
        } catch (error) {
            throw new Error('Encryption failed: ' + error.message);
        }
    }

    async deriveKey(pin, salt) {
        const encoder = new TextEncoder();
        const keyMaterial = await crypto.subtle.importKey(
            'raw',
            encoder.encode(pin),
            'PBKDF2',
            false,
            ['deriveKey']
        );

        return await crypto.subtle.deriveKey(
            {
                ...this.derivationParams,
                salt: salt
            },
            keyMaterial,
            this.algorithm,
            false,
            ['encrypt', 'decrypt']
        );
    }

    async stripMetadata(file) {
        if (!file.type.startsWith('image/')) return file;

        return new Promise((resolve) => {
            const img = new Image();
            const canvas = document.createElement('canvas');
            const ctx = canvas.getContext('2d');

            img.onload = () => {
                canvas.width = img.width;
                canvas.height = img.height;
                ctx.drawImage(img, 0, 0);
                canvas.toBlob(resolve, file.type);
            };

            img.src = URL.createObjectURL(file);
        });
    }

    async saveFile(encryptedFile, isDecoy = false) {
        const storeName = isDecoy ? 'decoyFiles' : 'files';
        return new Promise((resolve, reject) => {
            const transaction = this.db.transaction([storeName], 'readwrite');
            const store = transaction.objectStore(storeName);
            const request = store.add(encryptedFile);

            request.onerror = () => reject(request.error);
            request.onsuccess = () => resolve(request.result);
        });
    }

    async loadVaultFiles() {
        const files = await this.getFiles(this.isDecoyMode);
        this.renderFilesGrid(files);
    }

    async getFiles(isDecoy = false) {
        const storeName = isDecoy ? 'decoyFiles' : 'files';
        return new Promise((resolve, reject) => {
            const transaction = this.db.transaction([storeName], 'readonly');
            const store = transaction.objectStore(storeName);
            const request = store.getAll();

            request.onerror = () => reject(request.error);
            request.onsuccess = () => resolve(request.result);
        });
    }

    renderFilesGrid(files) {
        const grid = document.getElementById('files-grid');
        const emptyState = document.getElementById('empty-state');
        
        if (files.length === 0) {
            grid.innerHTML = '';
            emptyState.style.display = 'block';
            return;
        }

        emptyState.style.display = 'none';
        grid.innerHTML = files.map(file => `
            <div class="file-card" data-file-id="${file.id}">
                <div class="file-icon">${this.getFileIcon(file.type)}</div>
                <div class="file-name">${file.name}</div>
                <div class="file-size">${this.formatFileSize(file.size)}</div>
                <div class="file-actions">
                    <button class="file-action-btn" onclick="app.downloadFile(${file.id})" title="Download">⬇️</button>
                    <button class="file-action-btn" onclick="app.deleteFile(${file.id})" title="Delete">🗑️</button>
                </div>
            </div>
        `).join('');
    }

    getFileIcon(fileType) {
        if (fileType.startsWith('image/')) return '🖼️';
        if (fileType.startsWith('video/')) return '🎥';
        if (fileType.startsWith('audio/')) return '🎵';
        if (fileType.includes('pdf')) return '📄';
        if (fileType.includes('word') || fileType.includes('document')) return '📝';
        return '📁';
    }

    formatFileSize(bytes) {
        if (bytes === 0) return '0 B';
        const k = 1024;
        const sizes = ['B', 'KB', 'MB', 'GB'];
        const i = Math.floor(Math.log(bytes) / Math.log(k));
        return parseFloat((bytes / Math.pow(k, i)).toFixed(2)) + ' ' + sizes[i];
    }

    async downloadFile(fileId) {
        try {
            const files = await this.getFiles(this.isDecoyMode);
            const file = files.find(f => f.id === fileId);
            
            if (!file) throw new Error('File not found');
            
            this.showLoading(this.t('decryptingFile'));
            const decryptedBlob = await this.decryptFile(file, this.currentPin);
            
            // Create download link
            const url = URL.createObjectURL(decryptedBlob);
            const a = document.createElement('a');
            a.href = url;
            a.download = file.name;
            document.body.appendChild(a);
            a.click();
            document.body.removeChild(a);
            URL.revokeObjectURL(url);
            
            this.hideLoading();
            this.showSuccess(this.t('fileDecrypted'));
            
        } catch (error) {
            this.hideLoading();
            this.showError('Failed to decrypt file: ' + error.message);
        }
    }

    async decryptFile(encryptedFile, pin) {
        try {
            const key = await this.deriveKey(pin, encryptedFile.salt);
            
            const decrypted = await crypto.subtle.decrypt(
                { name: 'AES-GCM', iv: encryptedFile.iv },
                key,
                encryptedFile.encryptedData
            );

            return new Blob([decrypted], { type: encryptedFile.type });
        } catch (error) {
            throw new Error('Decryption failed: ' + error.message);
        }
    }

    async deleteFile(fileId) {
        if (confirm('Are you sure you want to delete this file?')) {
            try {
                const storeName = this.isDecoyMode ? 'decoyFiles' : 'files';
                await new Promise((resolve, reject) => {
                    const transaction = this.db.transaction([storeName], 'readwrite');
                    const store = transaction.objectStore(storeName);
                    const request = store.delete(fileId);

                    request.onerror = () => reject(request.error);
                    request.onsuccess = () => resolve();
                });

                await this.loadVaultFiles();
                this.showSuccess('File deleted successfully');
            } catch (error) {
                this.showError('Failed to delete file: ' + error.message);
            }
        }
    }

    showChangePinModal() {
        document.getElementById('change-pin-modal').classList.add('active');
        document.getElementById('new-pin').value = '';
        document.getElementById('confirm-pin').value = '';
    }

    hideModal(modalId) {
        document.getElementById(modalId).classList.remove('active');
    }

    async confirmPinChange() {
        const newPin = document.getElementById('new-pin').value;
        const confirmPin = document.getElementById('confirm-pin').value;

        if (newPin.length !== 6 || confirmPin.length !== 6) {
            this.showError('PIN must be 6 digits');
            return;
        }

        if (newPin !== confirmPin) {
            this.showError(this.t('pinsNotMatch'));
            return;
        }

        try {
            await this.setPin(newPin);
            this.currentPin = newPin;
            this.hideModal('change-pin-modal');
            this.showSuccess('PIN changed successfully');
        } catch (error) {
            this.showError('Failed to change PIN: ' + error.message);
        }
    }

    async showDecoyPinModal() {
        const decoyPin = prompt('Enter decoy PIN (6 digits):');
        if (decoyPin && decoyPin.length === 6) {
            await this.setDecoyPin(decoyPin);
            this.showSuccess(this.t('decoySet'));
        }
    }

    async wipeAllData(silent = false) {
        if (!silent && !confirm(this.t('wipeConfirm'))) {
            return;
        }

        try {
            // Clear IndexedDB
            const stores = ['files', 'settings', 'decoyFiles'];
            for (const storeName of stores) {
                await new Promise((resolve, reject) => {
                    const transaction = this.db.transaction([storeName], 'readwrite');
                    const store = transaction.objectStore(storeName);
                    const request = store.clear();

                    request.onerror = () => reject(request.error);
                    request.onsuccess = () => resolve();
                });
            }

            // Clear localStorage
            localStorage.clear();

            // Reset state
            this.currentPin = null;
            this.isDecoyMode = false;
            this.failedAttempts = 0;

            if (!silent) {
                this.showScreen('login');
                this.showSuccess(this.t('dataWiped'));
                document.querySelector('.setup-hint').style.display = 'block';
            }
        } catch (error) {
            if (!silent) {
                this.showError('Failed to wipe data: ' + error.message);
            }
        }
    }

    async exportBackup() {
        try {
            const files = await this.getFiles(false);
            const backupData = {
                version: '1.0',
                timestamp: new Date().toISOString(),
                files: files
            };

            const backupBlob = new Blob([JSON.stringify(backupData)], { type: 'application/json' });
            const url = URL.createObjectURL(backupBlob);
            const a = document.createElement('a');
            a.href = url;
            a.download = `tbox-backup-${new Date().toISOString().split('T')[0]}.tbox`;
            document.body.appendChild(a);
            a.click();
            document.body.removeChild(a);
            URL.revokeObjectURL(url);

            this.showSuccess(this.t('exportSuccess'));
        } catch (error) {
            this.showError('Failed to export backup: ' + error.message);
        }
    }

    async importBackup(file) {
        if (!file) return;

        try {
            this.showLoading('Importing backup...');
            const fileText = await file.text();
            const backupData = JSON.parse(fileText);

            if (backupData.files && Array.isArray(backupData.files)) {
                for (const file of backupData.files) {
                    await this.saveFile(file, false);
                }
                await this.loadVaultFiles();
                this.hideLoading();
                this.showSuccess(this.t('importSuccess'));
            } else {
                throw new Error('Invalid backup file format');
            }
        } catch (error) {
            this.hideLoading();
            this.showError('Failed to import backup: ' + error.message);
        }
    }

    async handleBiometricAuth() {
        if (!window.PublicKeyCredential) {
            this.showError(this.t('biometricNotSupported'));
            return;
        }

        // Simplified biometric implementation
        // In a real app, you'd use WebAuthn API
        this.showError('Biometric authentication will be available in future versions');
    }

    loadSettings() {
        const wipeOnFail = localStorage.getItem('wipeOnFail') === 'true';
        document.getElementById('wipe-on-fail').checked = wipeOnFail;
        
        const biometricEnabled = localStorage.getItem('biometricEnabled') === 'true';
        document.getElementById('biometric-toggle').checked = biometricEnabled;
        
        document.getElementById('language-select').value = this.currentLang;
    }

    changeLanguage(lang) {
        this.currentLang = lang;
        document.documentElement.dir = lang === 'ar' ? 'rtl' : 'ltr';
        document.documentElement.lang = lang;
        
        // Update language buttons
        document.querySelectorAll('.lang-btn').forEach(btn => {
            btn.classList.remove('active');
        });
        document.getElementById(`lang-${lang}`).classList.add('active');
        
        // Update all translatable elements
        this.updateTranslations();
    }

    updateTranslations() {
        const strings = this.translations[this.currentLang];
        document.querySelectorAll('[data-i18n]').forEach(element => {
            const key = element.getAttribute('data-i18n');
            if (strings[key]) {
                element.textContent = strings[key];
            }
        });

        document.querySelectorAll('[data-i18n-placeholder]').forEach(element => {
            const key = element.getAttribute('data-i18n-placeholder');
            if (strings[key]) {
                element.placeholder = strings[key];
            }
        });
    }

    t(key) {
        return this.translations[this.currentLang][key] || key;
    }

    showScreen(screenName) {
        document.querySelectorAll('.screen').forEach(screen => {
            screen.classList.remove('active');
        });
        document.getElementById(`${screenName}-screen`).classList.add('active');
    }

    showLoading(message = this.t('processing')) {
        document.getElementById('loading-text').textContent = message;
        document.getElementById('loading-overlay').classList.add('active');
    }

    hideLoading() {
        document.getElementById('loading-overlay').classList.remove('active');
    }

    showSuccess(message) {
        this.showNotification(message, 'success');
    }

    showError(message) {
        this.showNotification(message, 'error');
    }

    showLoginError(message) {
        const errorElement = document.getElementById('login-error');
        errorElement.textContent = message;
        setTimeout(() => {
            errorElement.textContent = '';
        }, 3000);
    }

    showNotification(message, type) {
        // Remove existing notifications
        document.querySelectorAll('.notification').forEach(notification => {
            notification.remove();
        });

        const notification = document.createElement('div');
        notification.className = `notification ${type}`;
        notification.textContent = message;
        document.body.appendChild(notification);

        setTimeout(() => {
            notification.remove();
        }, 3000);
    }
}

// Initialize the app when DOM is loaded
let app;
document.addEventListener('DOMContentLoaded', () => {
    app = new TBoxVault();
    window.app = app;
});

// Service Worker Registration
if ('serviceWorker' in navigator) {
    navigator.serviceWorker.register('/sw.js')
        .then(() => console.log('Service Worker registered'))
        .catch(err => console.log('Service Worker registration failed: ', err));
}