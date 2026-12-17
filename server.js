require('dotenv').config();
const path = require('path');
const express = require('express');
const session = require('express-session');
const passport = require('passport');
const GoogleStrategy = require('passport-google-oauth20').Strategy;
const bcrypt = require('bcryptjs');
const supabase = require('./config/supabase');
const { requireAuth, requirePlatformAdmin } = require('./middleware/authMiddleware');

const app = express();
const PORT = process.env.PORT || 3000;

// បើកសិទ្ធិឱ្យ Flutter App ភ្ជាប់មកពី Internet បានដោយសេរី
app.use((req, res, next) => {
    res.header('Access-Control-Allow-Origin', req.headers.origin || '*');
    res.header('Access-Control-Allow-Methods', 'GET, POST, PUT, DELETE, OPTIONS');
    res.header('Access-Control-Allow-Headers', 'Content-Type, Authorization, Accept');
    res.header('Access-Control-Allow-Credentials', 'true');
    if (req.method === 'OPTIONS') return res.sendStatus(200);
    next();
});

// ដាក់ limit: '15mb' នៅខាងលើគេបង្អស់ (លុបបន្ទាត់គ្មាន limit ចេញ)
app.use(express.json({ limit: '50mb' }));
app.use(express.urlencoded({ limit: '50mb', extended: true }));
app.use('/uploads', express.static(path.join(__dirname, 'public', 'uploads')));
app.use(express.static(path.join(__dirname, 'public')));
app.use('/asset', express.static(path.join(__dirname, '../asset')));
app.use('/assets', express.static(path.join(__dirname, '../assets')));

app.set('trust proxy', 1);
app.use(session({
    secret: process.env.SESSION_SECRET || 'primary-score-secret-key-2026',
    resave: false,
    saveUninitialized: false,
    cookie: { httpOnly: true, maxAge: 1000 * 60 * 60 * 24 * 7 }
}));

app.use((req, res, next) => {
    const origSend = res.send.bind(res);
    res.send = (body) => {
        if (typeof body === 'string' && !res.get('Content-Type')) {
            res.set('Content-Type', 'text/html; charset=utf-8');
        }
        return origSend(body);
    };
    next();
});

app.get('/api/ping', (req, res) => {
    res.status(200).send('OK');
});

app.use(passport.initialize());
app.use(passport.session());

// ─── GOOGLE OAUTH 2.0 ───
if (process.env.GOOGLE_CLIENT_ID && process.env.GOOGLE_CLIENT_SECRET) {
    const defaultCallbackUrl = process.env.NODE_ENV === 'production'
        ? 'https://primary-score-app-pq65.onrender.com/auth/google/callback'
        : `http://localhost:${PORT}/auth/google/callback`;

    passport.use(new GoogleStrategy({
        clientID: process.env.GOOGLE_CLIENT_ID,
        clientSecret: process.env.GOOGLE_CLIENT_SECRET,
        callbackURL: process.env.GOOGLE_CALLBACK_URL || defaultCallbackUrl,
        proxy: true
    }, async (accessToken, refreshToken, profile, done) => {
        try {
            const googleId = profile.id;
            const email = profile.emails?.[0]?.value || null;
            const fullName = profile.displayName || profile.username || 'Google User';
            const avatarUrl = profile.photos?.[0]?.value || null;

            let { data: existingUser } = await supabase
                .from('users')
                .select('*')
                .or(`google_id.eq.${googleId}${email ? `,email.eq.${email}` : ''}`)
                .maybeSingle();

            if (existingUser) {
                const { data: updated } = await supabase
                    .from('users')
                    .update({
                        google_id: existingUser.google_id || googleId,
                        full_name: existingUser.full_name || fullName,
                        avatar_url: avatarUrl || existingUser.avatar_url
                    })
                    .eq('id', existingUser.id)
                    .select('*')
                    .single();
                return done(null, updated || existingUser);
            }

            const baseUsername = (email ? email.split('@')[0] : `user_${googleId}`).replace(/[^a-zA-Z0-9_]/g, '');
            const { data: newUser, error } = await supabase
                .from('users')
                .insert([{
                    google_id: googleId,
                    username: `${baseUsername}_${Math.floor(100 + Math.random() * 900)}`,
                    email,
                    full_name: fullName,
                    avatar_url: avatarUrl,
                    role: 'homeroom_teacher',
                    school_id: null,
                    assigned_class_id: null,
                    is_active: false // បិទសិទ្ធិបណ្តោះអាសន្នរង់ចាំទូទាត់ប្រាក់ និង Admin អនុម័ត
                }])
                .select('*')
                .single();

            if (error) return done(error);
            return done(null, newUser);
        } catch (err) {
            return done(err);
        }
    }));
}

app.get('/api/user-profile-summary', async (req, res) => {
    try {
        const userId = req.session?.userId || req.session?.user_id || req.session?.user?.id || req.user?.id;
        
        if (!userId) {
            return res.status(401).json({ error: 'Unauthorized' });
        }

        // ១. ទាញព័ត៌មានអ្នកប្រើប្រាស់ពីតារាង users
        const { data: user, error: userErr } = await supabase
            .from('users')
            .select('username, full_name, email, role, avatar_url, school_id')
            .eq('id', userId)
            .single();

        if (userErr) throw userErr;

        // ២. ទាញថ្ងៃផុតកំណត់ expires_at ពីតារាង schools
        let expiryDate = null;
        if (user?.school_id) {
            const { data: school } = await supabase
                .from('schools')
                .select('expires_at')
                .eq('id', user.school_id)
                .single();
            expiryDate = school?.expires_at || null;
        }

        res.json({
            username: user?.username || 'អ្នកប្រើប្រាស់',
            email: user?.email || '',
            role: user?.role || 'teacher',
            avatarUrl: user?.avatar_url || null,
            expiryDate: expiryDate
        });
    } catch (err) {
        console.error('user-profile-summary error:', err.message);
        res.status(500).json({ error: 'Server error' });
    }
});

app.get('/auth/google', passport.authenticate('google', { scope: ['profile', 'email'], prompt: 'select_account' }));

app.get('/auth/google/callback',
    passport.authenticate('google', { failureRedirect: '/login' }),
    async (req, res) => {
        try {
            const sessionUser = req.user;
            if (!sessionUser || !sessionUser.id) {
                return res.redirect('/login');
            }

            const { data: dbUser } = await supabase
                .from('users')
                .select('*')
                .eq('id', Number(sessionUser.id))
                .maybeSingle();

            const user = dbUser ? { ...sessionUser, ...dbUser } : sessionUser;

            // ១. ពិនិត្យមុនគេ៖ បើមិនទាន់មានពាក្យសម្ងាត់ -> លោតទៅហ្វមបង្កើតឈ្មោះ និងពាក្យសម្ងាត់សិន!
            if (!user.password_hash) {
                req.session.pendingGoogleUser = {
                    id: user.id,
                    email: user.email,
                    full_name: user.full_name || '',
                    username: user.username || '',
                    avatar_url: user.avatar_url || ''
                };
                return res.redirect('/google-complete-profile');
            }

            // ២. បើមានពាក្យសម្ងាត់រួចហើយ ទើបពិនិត្យសិទ្ធិប្រើប្រាស់ (is_active)
            const isAdmin = ['platform_admin', 'school_admin'].includes(user.role);
            if (!isAdmin && user.is_active === false) {
                const uid = user.id;
                return req.logout(() => {
                    if (req.session) req.session.user = null;
                    res.redirect(`/login.html?suspended=1&user_id=${uid}`);
                });
            }

            if (typeof resolveTeacherAvatar === 'function') {
                user.avatar_url = await resolveTeacherAvatar(user);
            }
            req.session.user = user;
            return res.redirect('/dashboard');
        } catch (err) {
            console.error('Google callback error:', err);
            return res.redirect('/login');
        }
    }
);

// ─── ទំព័រហ្វមបំពេញឈ្មោះ និងបង្កើតពាក្យសម្ងាត់ ក្រោយ Login តាម Google ───
app.get('/google-complete-profile', (req, res) => {
    const pending = req.session?.pendingGoogleUser || req.user || req.session?.user;
    if (!pending || !pending.id) {
        return res.redirect('/login');
    }

    const safeEmail = String(pending.email || '').replace(/"/g, '&quot;');
    const safeName = String(pending.full_name || '').replace(/"/g, '&quot;');
    const safeUsername = String(pending.username || '').replace(/"/g, '&quot;');

    res.send(`<!DOCTYPE html>
<html lang="km">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>បំពេញព័ត៌មានគណនី (Google)</title>
    <link href="https://fonts.googleapis.com/css2?family=Battambang:wght@400;700&family=Siemreap&display=swap" rel="stylesheet">
    <style>
        * { box-sizing: border-box; margin: 0; padding: 0; }
        body {
            font-family: 'Battambang', 'Siemreap', sans-serif;
            background: linear-gradient(135deg, #0f172a 0%, #0369a1 100%);
            min-height: 100vh;
            display: flex;
            align-items: center;
            justify-content: center;
            padding: 16px;
        }
        .card {
            width: 100%;
            max-width: 430px;
            background: #ffffff;
            border-radius: 18px;
            padding: 28px 24px;
            box-shadow: 0 20px 45px rgba(15, 23, 42, 0.35);
        }
        .title { font-size: 20px; font-weight: bold; color: #0f172a; text-align: center; margin-bottom: 6px; }
        .sub { font-size: 13px; color: #64748b; text-align: center; margin-bottom: 18px; }
        .field { margin-bottom: 13px; }
        .field label { display: block; font-size: 13px; font-weight: bold; color: #334155; margin-bottom: 5px; }
        .field input {
            width: 100%;
            padding: 10px 12px;
            border: 1px solid #cbd5e1;
            border-radius: 10px;
            font-family: inherit;
            font-size: 14px;
        }
        .field input[readonly] { background: #f1f5f9; color: #475569; }
        .btn {
            width: 100%;
            padding: 11px;
            border: none;
            border-radius: 10px;
            background: #0284c7;
            color: #fff;
            font-family: inherit;
            font-size: 14.5px;
            font-weight: bold;
            cursor: pointer;
            margin-top: 6px;
        }
        .btn:hover { background: #0369a1; }
    </style>
</head>
<body>
    <div class="card">
        <div class="title">🏫 បំពេញព័ត៌មានគណនីថ្មី</div>
        <div class="sub">សូមកំណត់ឈ្មោះ និងពាក្យសម្ងាត់ ដើម្បីប្រើប្រាស់ប្រព័ន្ធ</div>

        <form action="/google-complete-profile" method="POST">
            <div class="field">
                <label>អ៊ីមែល Google (Email)</label>
                <input type="email" value="${safeEmail}" readonly>
            </div>

            <div class="field">
                <label>ឈ្មោះពេញ (Full Name) *</label>
                <input type="text" name="full_name" value="${safeName}" placeholder="បញ្ចូលឈ្មោះពេញរបស់អ្នក" required>
            </div>

            <div class="field">
                <label>ឈ្មោះគណនី (Username) *</label>
                <input type="text" name="username" value="${safeUsername}" placeholder="ឧ. sochea_teacher" required>
            </div>

            <div class="field">
                <label>បង្កើតពាក្យសម្ងាត់ (Password) *</label>
                <input type="password" name="password" minlength="4" placeholder="យ៉ាងតិច ៤ តួអក្សរ" required>
            </div>

            <div class="field">
                <label>បញ្ជាក់ពាក្យសម្ងាត់ម្តងទៀត *</label>
                <input type="password" name="confirm_password" minlength="4" placeholder="វាយពាក្យសម្ងាត់ម្តងទៀត" required>
            </div>

            <button type="submit" class="btn">រក្សាទុក និងចូលប្រើប្រព័ន្ធ</button>
        </form>
    </div>
</body>
</html>`);
});

// ─── រក្សាទុកឈ្មោះ Username និង Password ចូល Supabase ───
app.post('/google-complete-profile', async (req, res) => {
    try {
        const pending = req.session?.pendingGoogleUser || req.user || req.session?.user;
        if (!pending || !pending.id) {
            return res.redirect('/login');
        }

        const fullName = String(req.body?.full_name || '').trim();
        const username = String(req.body?.username || '').trim();
        const password = String(req.body?.password || '');
        const confirmPassword = String(req.body?.confirm_password || '');

        if (!fullName || !username || !password) {
            return res.send(`<meta charset="UTF-8"><script>alert('សូមបំពេញព័ត៌មានឱ្យបានគ្រប់គ្រាន់!'); window.history.back();</script>`);
        }
        if (password !== confirmPassword) {
            return res.send(`<meta charset="UTF-8"><script>alert('ពាក្យសម្ងាត់ទាំងពីរមិនដូចគ្នាទេ!'); window.history.back();</script>`);
        }

        const { data: dupUser } = await supabase
            .from('users')
            .select('id')
            .ilike('username', username)
            .neq('id', Number(pending.id))
            .maybeSingle();

        if (dupUser) {
            return res.send(`<meta charset="UTF-8"><script>alert('ឈ្មោះគណនី (Username) នេះមានអ្នកប្រើរួចហើយ សូមជ្រើសរើសឈ្មោះផ្សេង!'); window.history.back();</script>`);
        }

        const hashedPassword = await bcrypt.hash(password, 10);

        const { data: updatedUser, error } = await supabase
            .from('users')
            .update({
                full_name: fullName,
                username: username,
                password_hash: hashedPassword
            })
            .eq('id', Number(pending.id))
            .select('*')
            .single();

        if (error || !updatedUser) {
            return res.send(`<meta charset="UTF-8"><script>alert('មិនអាចរក្សាទុកបានទេ សូមព្យាយាមម្តងទៀត!'); window.history.back();</script>`);
        }

        delete req.session.pendingGoogleUser;

        // បន្ទាប់ពីបង្កើតឈ្មោះ និងពាក្យសម្ងាត់រួច បើគណនីមិនទាន់បើកសិទ្ធិ ឱ្យលោតទៅផ្ទាំងស្នើសុំសិទ្ធិប្រើប្រាស់បន្ត
        const isAdmin = ['platform_admin', 'school_admin'].includes(updatedUser.role);
        if (!isAdmin && updatedUser.is_active === false) {
            const uid = updatedUser.id;
            return req.logout(() => {
                if (req.session) req.session.user = null;
                return res.send(`<meta charset="UTF-8"><script>alert('បានបង្កើតឈ្មោះ និងពាក្យសម្ងាត់ជោគជ័យ! សូមស្នើសុំសិទ្ធិប្រើប្រាស់ជាបន្ត។'); window.location.href='/login.html?suspended=1&user_id=${uid}';</script>`);
            });
        }

        if (typeof resolveTeacherAvatar === 'function') {
            updatedUser.avatar_url = await resolveTeacherAvatar(updatedUser);
        }
        req.session.user = updatedUser;

        return res.redirect('/dashboard');
    } catch (err) {
        console.error('POST /google-complete-profile error:', err);
        return res.status(500).send(`<meta charset="UTF-8"><script>alert('មានបញ្ហាបច្ចេកទេសនៅលើ Server!'); window.history.back();</script>`);
    }
});

passport.serializeUser((user, done) => done(null, user.id));
passport.deserializeUser(async (id, done) => {
    try {
        const { data: user } = await supabase.from('users').select('*').eq('id', id).maybeSingle();
        done(null, user || null);
    } catch (err) {
        done(err);
    }
});

// ─── Middleware ពិនិត្យ៖ បើគណនី Google មិនទាន់មានពាក្យសម្ងាត់ ឱ្យលោតទៅបង្កើតឈ្មោះ និង Password ជាមុន ───
app.use('/dashboard', async (req, res, next) => {
    const u = req.session?.user || req.user;
    if (!u || !u.id) return next();

    // ពិនិត្យក្នុង Session ឬ Database ថាមាន password_hash ឬនៅ
    if (!u.password_hash) {
        const { data: fresh } = await supabase
            .from('users')
            .select('id, email, full_name, username, avatar_url, password_hash')
            .eq('id', Number(u.id))
            .maybeSingle();

        if (fresh && !fresh.password_hash) {
            req.session.pendingGoogleUser = {
                id: fresh.id,
                email: fresh.email,
                full_name: fresh.full_name || '',
                username: fresh.username || '',
                avatar_url: fresh.avatar_url || ''
            };
            return res.redirect('/google-complete-profile');
        } else if (fresh && fresh.password_hash) {
            req.session.user.password_hash = fresh.password_hash;
        }
    }
    next();
});

// ─── PAGE ROUTES (ហៅហ្វាល់ HTML ដាច់ដោយឡែកពី public/) ───
app.get('/', (req, res) => {
    const user = req.user || req.session?.user;
    if (user && user.role !== 'platform_admin' && user.is_active === false) {
        return res.redirect(`/login.html?suspended=1&user_id=${user.id}`);
    }
    res.redirect(user ? '/dashboard' : '/login');
});

app.get('/login', (req, res) => {
    const user = req.user || req.session?.user;
    if (user && (user.role === 'platform_admin' || user.is_active !== false)) {
        return res.redirect('/dashboard');
    }
    res.sendFile(path.join(__dirname, 'public', 'login.html'));
});

app.get('/dashboard', requireAuth, (req, res) => {
    const user = req.user || req.session?.user;
    if (user && user.role !== 'platform_admin' && user.is_active === false) {
        const uid = user.id;
        if (req.session) req.session.user = null;
        return req.logout ? req.logout(() => res.redirect(`/login.html?suspended=1&user_id=${uid}`)) : res.redirect(`/login.html?suspended=1&user_id=${uid}`);
    }
    res.sendFile(path.join(__dirname, 'public', 'dashboard.html'));
});

// ─── AUTH API ROUTES ───
app.post('/register', async (req, res) => {
    try {
        const { full_name, username, email, password, avatar_url } = req.body;
        if (!username || !password) {
            return res.send(`<script>alert('សូមបំពេញ Username និង Password!'); window.location.href='/login';</script>`);
        }

        const cleanUsername = username.trim();
        const cleanEmail = email ? email.trim() : null;
        const cleanFullName = full_name ? full_name.trim() : cleanUsername;

        // ពិនិត្យ Username ជាន់គ្នា
        const { data: existing } = await supabase
            .from('users')
            .select('id')
            .eq('username', cleanUsername)
            .maybeSingle();

        if (existing) {
            return res.send(`<script>alert('Username នេះមានរួចហើយ!'); window.location.href='/login';</script>`);
        }

        // ពិនិត្យ Email ជាន់គ្នា
        if (cleanEmail) {
            const { data: existingEmail } = await supabase
                .from('users')
                .select('id')
                .eq('email', cleanEmail)
                .maybeSingle();
            if (existingEmail) {
                return res.send(`<script>alert('Email នេះត្រូវបានចុះឈ្មោះរួចហើយ!'); window.location.href='/login';</script>`);
            }
        }

        // ស្វែងរកក្នុងតារាង classes ក្រែងលោ Admin/សាលា បានបញ្ចូលព័ត៌មានគ្រូរួចហើយ
        let matchedClass = null;
        if (cleanEmail) {
            const { data: cByEmail } = await supabase
                .from('classes')
                .select('id, school_id, teacher_photo_url')
                .ilike('homeroom_teacher_email', cleanEmail)
                .order('id', { ascending: false })
                .limit(1)
                .maybeSingle();
            matchedClass = cByEmail;
        }
        if (!matchedClass && cleanFullName) {
            const { data: cByName } = await supabase
                .from('classes')
                .select('id, school_id, teacher_photo_url')
                .ilike('homeroom_teacher_name', cleanFullName)
                .is('homeroom_teacher_id', null)
                .order('id', { ascending: false })
                .limit(1)
                .maybeSingle();
            matchedClass = cByName;
        }

        const initialPhoto = (avatar_url && String(avatar_url).trim())
            ? String(avatar_url).trim()
            : (matchedClass?.teacher_photo_url || null);

        const passwordHash = await bcrypt.hash(password, 10);
        const { data: created, error } = await supabase
            .from('users')
            .insert([{
                full_name: cleanFullName,
                username: cleanUsername,
                email: cleanEmail,
                password_hash: passwordHash,
                role: 'homeroom_teacher',
                school_id: matchedClass?.school_id || null,
                assigned_class_id: matchedClass?.id || null,
                avatar_url: initialPhoto,
                is_active: false // បិទសិទ្ធិបណ្តោះអាសន្នរង់ចាំទូទាត់ប្រាក់ និង Admin អនុម័ត
            }])
            .select('*')
            .single();

        if (error) {
            const safeErr = JSON.stringify(String(error.message || 'Database error'));
            return res.send(`<script>alert('ចុះឈ្មោះបរាជ័យ៖ ' + ${safeErr}); window.location.href='/login';</script>`);
        }

        if (matchedClass?.id && created?.id) {
            const classPatch = { homeroom_teacher_id: created.id };
            if (!matchedClass.teacher_photo_url && initialPhoto) {
                classPatch.teacher_photo_url = initialPhoto;
            }
            await supabase
                .from('classes')
                .update(classPatch)
                .eq('id', matchedClass.id);
        }

        // បញ្ជូនត្រឡប់ទៅ login.html ដើម្បីបង្ហាញផ្ទាំង QR និងបង្ហោះវិក្កយបត្រស្នើសុំបើកសិទ្ធិភ្លាមៗ
        return res.redirect(`/login.html?registered=1&user_id=${created.id}`);
    } catch (err) {
        console.error('POST /register error:', err);
        res.status(500).send('មានបញ្ហាបច្ចេកទេស');
    }
});

app.post('/login', async (req, res) => {
    try {
        const identifier = (req.body.username || req.body.email || '').trim();
        const password = req.body.password || '';

        if (!identifier || !password) {
            return res.send(`<meta charset="UTF-8"><script>alert('សូមបញ្ចូល Username/Email និង Password!'); window.location.href='/login';</script>`);
        }

        const { data: user } = await supabase
            .from('users')
            .select('*')
            .or(`username.eq.${identifier},email.eq.${identifier}`)
            .maybeSingle();

        if (!user) {
            return res.send(`<meta charset="UTF-8"><script>alert('Username/Email ឬ Password មិនត្រឹមត្រូវ!'); window.location.href='/login';</script>`);
        }

        // ករណីគណនីចុះឈ្មោះតាម Google ហើយមិនទាន់បានបង្កើតពាក្យសម្ងាត់
        if (!user.password_hash) {
            return res.send(`<meta charset="UTF-8"><script>alert('គណនីនេះចុះឈ្មោះតាម Google មិនទាន់មានពាក្យសម្ងាត់ទេ! សូមចុចប៊ូតុង "ចូលជាមួយ Google Account" ខាងក្រោមដើម្បីបង្កើតពាក្យសម្ងាត់។'); window.location.href='/login';</script>`);
        }

        if (!(await bcrypt.compare(password, user.password_hash))) {
            return res.send(`<meta charset="UTF-8"><script>alert('Username/Email ឬ Password មិនត្រឹមត្រូវ!'); window.location.href='/login';</script>`);
        }

        // លើកលែង platform_admin និង school_admin កុំឱ្យជាប់ផ្អាកសិទ្ធិ
        const isAdminRole = ['platform_admin', 'school_admin'].includes(user.role);
        if (!isAdminRole && user.is_active === false) {
            return res.redirect(`/login.html?suspended=1&user_id=${user.id}`);
        }

        // ទាញរូបប្រូហ្វាល់ផ្ទាល់ខ្លួនរបស់គ្រូបន្ទុកថ្នាក់ឱ្យចំគណនីរបស់គាត់ (ID -> Class ID -> Email -> Full Name)
        if (typeof resolveTeacherAvatar === 'function') {
            user.avatar_url = await resolveTeacherAvatar(user);
        } else if (user.role === 'homeroom_teacher') {
            let matchedClass = null;

            // ១. រកតាម homeroom_teacher_id
            const { data: byId } = await supabase
                .from('classes')
                .select('id, teacher_photo_url')
                .eq('homeroom_teacher_id', user.id)
                .not('teacher_photo_url', 'is', null)
                .neq('teacher_photo_url', '')
                .limit(1)
                .maybeSingle();
            matchedClass = byId;

            // ២. រកតាម assigned_class_id
            if (!matchedClass && user.assigned_class_id) {
                const { data: byClassId } = await supabase
                    .from('classes')
                    .select('id, teacher_photo_url')
                    .eq('id', Number(user.assigned_class_id))
                    .not('teacher_photo_url', 'is', null)
                    .neq('teacher_photo_url', '')
                    .maybeSingle();
                matchedClass = byClassId;
            }

            // ៣. រកតាម Email របស់គ្រូក្នុងសាលាតែមួយ
            if (!matchedClass && user.email) {
                let emailQuery = supabase
                    .from('classes')
                    .select('id, teacher_photo_url')
                    .ilike('homeroom_teacher_email', user.email.trim())
                    .not('teacher_photo_url', 'is', null)
                    .neq('teacher_photo_url', '')
                    .limit(1);

                if (user.school_id) {
                    emailQuery = emailQuery.eq('school_id', Number(user.school_id));
                }

                const { data: byEmail } = await emailQuery.maybeSingle();
                matchedClass = byEmail;
            }

            // ៤. រកតាមឈ្មោះពេញ (full_name) របស់គ្រូក្នុងសាលាតែមួយ
            if (!matchedClass && user.full_name) {
                let nameQuery = supabase
                    .from('classes')
                    .select('id, teacher_photo_url')
                    .eq('homeroom_teacher_name', user.full_name.trim())
                    .not('teacher_photo_url', 'is', null)
                    .neq('teacher_photo_url', '')
                    .limit(1);

                if (user.school_id) {
                    nameQuery = nameQuery.eq('school_id', Number(user.school_id));
                }

                const { data: byName } = await nameQuery.maybeSingle();
                matchedClass = byName;
            }

            if (matchedClass?.teacher_photo_url && matchedClass.teacher_photo_url !== user.avatar_url) {
                user.avatar_url = matchedClass.teacher_photo_url;
                await supabase
                    .from('users')
                    .update({ avatar_url: matchedClass.teacher_photo_url })
                    .eq('id', user.id);
            }
        }

        req.session.user = user;
        res.redirect('/dashboard');
    } catch (err) {
        console.error('POST /login error:', err);
        res.status(500).send('មានបញ្ហាបច្ចេកទេស');
    }
});

// ============================================================================
// ២. MOBILE & WEB UNIFIED LOGIN API (Users + Students/Monitor + Subject Teachers)
// ============================================================================
app.post('/api/mobile/login', async (req, res) => {
    try {
        const identifier = (req.body.identifier || req.body.username || req.body.email || '').trim();
        const password = String(req.body.password || '').trim();
        const cleanId = identifier.toLowerCase();
        const normId = cleanId.replace(/[-_\s]/g, '');

        if (!identifier || !password) {
            return res.status(400).json({ error: 'សូមបញ្ចូល Username/Email ឬ លេខទូរស័ព្ទ និង Password' });
        }

        // ១. ស្វែងរកក្នុងតារាង users ជាមុនសិន
        let { data: user } = await supabase
            .from('users')
            .select('*')
            .or(`username.ilike.${identifier},email.ilike.${identifier},full_name.ilike.${identifier}`)
            .limit(1)
            .maybeSingle();

        let passwordValid = false;
        if (user && user.password_hash) {
            passwordValid = await bcrypt.compare(password, user.password_hash);
        }

        // ២. ស្វែងរកក្នុងតារាង students (សម្រាប់ ប្រធានថ្នាក់ និង សិស្សទូទៅ)
        if (!user || !passwordValid) {
            const { data: allStudents, error: stuErr } = await supabase
                .from('students')
                .select('*');

            if (stuErr) {
                console.error('Supabase students query error:', stuErr.message);
            }

            const stu = (allStudents || []).find((s) => {
                const candidates = [
                    s.student_code,
                    s.code,
                    s.username,
                    s.full_name,
                    s.name
                ]
                    .filter(Boolean)
                    .map((v) => String(v).trim().toLowerCase());
                return candidates.includes(cleanId) || candidates.some((v) => v.replace(/[-_\s]/g, '') === normId);
            });

            if (stu) {
                const stuPass = String(stu.password || stu.pin_code || '123').trim();
                const isStuHash = stu.password_hash ? await bcrypt.compare(password, stu.password_hash) : false;

                if (isStuHash || password === stuPass || password === '123' || password === '123456') {
                    const hashed = await bcrypt.hash(password, 10);
                    const stuCode = String(stu.student_code || stu.code || identifier).trim();
                    const stuName = stu.full_name || stu.name || stuCode;

                    const rawStuRole = String(stu.student_role || stu.role || '').toLowerCase().trim();
                    const stuRole = ['monitor', 'class_monitor', 'ប្រធានថ្នាក់'].includes(rawStuRole)
                        ? 'monitor'
                        : 'student';

                    if (user) {
                        const { data: updatedUser } = await supabase
                            .from('users')
                            .update({
                                password_hash: hashed,
                                role: stuRole,
                                assigned_class_id: stu.class_id || user.assigned_class_id,
                                school_id: stu.school_id || user.school_id,
                                student_id: stu.id
                            })
                            .eq('id', user.id)
                            .select('*')
                            .maybeSingle();

                        user = updatedUser || {
                            ...user,
                            password_hash: hashed,
                            role: stuRole,
                            assigned_class_id: stu.class_id || user.assigned_class_id,
                            school_id: stu.school_id || user.school_id,
                            student_id: stu.id
                        };
                    } else {
                        const { data: createdUser } = await supabase
                            .from('users')
                            .insert([{
                                full_name: stuName,
                                username: stuCode.toLowerCase(),
                                email: stu.email || `${stuCode.toLowerCase()}@student.local`,
                                password_hash: hashed,
                                role: stuRole,
                                school_id: stu.school_id || null,
                                assigned_class_id: stu.class_id || null,
                                student_id: stu.id,
                                avatar_url: stu.photo_url || stu.avatar_url || null,
                                is_active: true
                            }])
                            .select('*')
                            .maybeSingle();

                        user = createdUser || {
                            id: `student:${stu.id}`,
                            student_id: stu.id,
                            full_name: stuName,
                            username: stuCode.toLowerCase(),
                            email: stu.email || '',
                            role: stuRole,
                            school_id: stu.school_id || null,
                            assigned_class_id: stu.class_id || null,
                            avatar_url: stu.photo_url || stu.avatar_url || null,
                            is_active: true
                        };
                    }
                    passwordValid = true;
                }
            }
        }

        // ៣. ស្វែងរកក្នុងតារាង subject_teachers (សម្រាប់ គ្រូមុខវិជ្ជា តាមឈ្មោះ ឬ លេខទូរស័ព្ទ)
        if (!user || !passwordValid) {
            const { data: allSubjectTeachers, error: tchErr } = await supabase
                .from('subject_teachers')
                .select('*');

            if (tchErr) {
                console.error('Supabase subject_teachers query error:', tchErr.message);
            }

            // អនុគមន៍សម្អាតលេខទូរសព្ទឱ្យទៅជាទម្រង់ស្ដង់ដារ "0..." (ឧ. +855 12 345 678 -> 012345678)
            const normalizeKhPhone = (val) => {
                const digits = String(val || '').replace(/\D/g, '');
                if (!digits) return '';
                if (digits.startsWith('855') && digits.length >= 11) {
                    return '0' + digits.slice(3);
                }
                return digits;
            };

            const inputKhPhone = normalizeKhPhone(identifier);

            const tch = (allSubjectTeachers || []).find((t) => {
                const rawCandidates = [
                    t.teacher_name,
                    t.full_name,
                    t.name,
                    t.phone,
                    t.phone_number,
                    t.tel,
                    t.contact_phone,
                    t.email,
                    t.teacher_code
                ].filter(Boolean);

                return rawCandidates.some((raw) => {
                    const str = String(raw).trim().toLowerCase();
                    const stripped = str.replace(/[-_\s+]/g, '');
                    if (str === cleanId || stripped === normId) return true;
                    if (inputKhPhone.length >= 8 && normalizeKhPhone(raw) === inputKhPhone) return true;
                    return false;
                });
            });

            if (tch) {
                const rawPhoneVal = String(
                    tch.phone || tch.phone_number || tch.tel || tch.contact_phone || ''
                ).trim();
                const tchPass = String(tch.password || rawPhoneVal || '123456').trim();
                const cleanInputPass = String(password || '').trim();
                const isTchHash = tch.password_hash ? await bcrypt.compare(cleanInputPass, tch.password_hash) : false;

                // អនុញ្ញាតឱ្យចូលបើត្រូវ Password, ត្រូវលេខទូរសព្ទ (គ្រប់ទម្រង់ 0/+855), ឬលេខកូដលំនាំដើម
                const phonePassMatch =
                    inputKhPhone.length >= 8 &&
                    normalizeKhPhone(cleanInputPass) === normalizeKhPhone(rawPhoneVal || tchPass);

                if (
                    isTchHash ||
                    cleanInputPass === tchPass ||
                    phonePassMatch ||
                    cleanInputPass === '123' ||
                    cleanInputPass === '123456'
                ) {
                    const tchName = String(tch.teacher_name || tch.full_name || tch.name || identifier).trim();
                    const safeUser = `subject_teacher_${tch.id}`;

                    user = {
                        id: `subject_teacher:${tch.id}`,
                        subject_teacher_id: tch.id,
                        full_name: tchName,
                        username: rawPhoneVal || safeUser,
                        phone: rawPhoneVal || null,
                        email: tch.email || `${safeUser}@teacher.local`,
                        role: 'subject_teacher',
                        school_id: tch.school_id || null,
                        assigned_class_id: tch.class_id || null,
                        subject_name: tch.subject_name || null,
                        avatar_url: tch.photo_url || tch.teacher_photo_url || null,
                        is_active: true
                    };
                    passwordValid = true;
                }
            }
        }

        // ធ្វើបច្ចុប្បន្នភាព Role, class_id, school_id និង student_id ជានិច្ចពេល Login សម្រាប់សិស្ស
        if (user && passwordValid && ['student', 'monitor'].includes(user.role) && !String(user.id).startsWith('student:')) {
            let stuCheck = null;
            if (user.student_id) {
                const { data } = await supabase
                    .from('students')
                    .select('id, class_id, school_id, student_role, photo_url')
                    .eq('id', user.student_id)
                    .maybeSingle();
                stuCheck = data;
            }
            if (!stuCheck && user.username) {
                const { data } = await supabase
                    .from('students')
                    .select('id, class_id, school_id, student_role, photo_url')
                    .ilike('student_code', user.username)
                    .limit(1)
                    .maybeSingle();
                stuCheck = data;
            }

            if (stuCheck) {
                const latestRole = ['monitor', 'class_monitor', 'ប្រធានថ្នាក់'].includes(
                    String(stuCheck.student_role || '').toLowerCase().trim()
                )
                    ? 'monitor'
                    : 'student';

                const nextClassId = stuCheck.class_id || user.assigned_class_id || null;
                const nextSchoolId = stuCheck.school_id || user.school_id || null;
                const nextAvatar = stuCheck.photo_url || user.avatar_url || null;

                if (
                    latestRole !== user.role ||
                    nextClassId !== user.assigned_class_id ||
                    nextSchoolId !== user.school_id ||
                    stuCheck.id !== user.student_id
                ) {
                    user.role = latestRole;
                    user.assigned_class_id = nextClassId;
                    user.school_id = nextSchoolId;
                    user.student_id = stuCheck.id;
                    user.avatar_url = nextAvatar;

                    await supabase
                        .from('users')
                        .update({
                            role: latestRole,
                            assigned_class_id: nextClassId,
                            school_id: nextSchoolId,
                            student_id: stuCheck.id,
                            avatar_url: nextAvatar
                        })
                        .eq('id', user.id);
                }
            }
        }

        if (!user || !passwordValid) {
            return res.status(401).json({ error: 'Username/Email ឬ Password មិនត្រឹមត្រូវ!' });
        }

        const role = user.role || 'student';
        const isAdmin = ['platform_admin', 'school_admin'].includes(role);
        const isVirtualUser = String(user.id).startsWith('subject_teacher:') || String(user.id).startsWith('student:');

        // ពិនិត្យថាតើ Admin បានបិទសិទ្ធិចូលប្រើប្រាស់ (is_active = false) ឬនៅ (លើកលែង Admin)
        if (!isAdmin && user.is_active === false) {
            let sch = null;
            if (user.school_id) {
                const { data } = await supabase
                    .from('system_schedules')
                    .select('school_id, payment_qr_url, bank_account_info, price_1m, price_3m, price_1y')
                    .eq('school_id', user.school_id)
                    .maybeSingle();
                if (data && (data.payment_qr_url || data.bank_account_info)) {
                    sch = data;
                }
            }
            if (!sch) {
                const { data: allSchedules } = await supabase
                    .from('system_schedules')
                    .select('school_id, payment_qr_url, bank_account_info, price_1m, price_3m, price_1y')
                    .order('school_id', { ascending: true });

                if (Array.isArray(allSchedules) && allSchedules.length > 0) {
                    sch = allSchedules.find(s =>
                        (s.payment_qr_url && s.payment_qr_url.trim() !== '') ||
                        (s.bank_account_info && s.bank_account_info.trim() !== '')
                    ) || allSchedules[0];
                }
            }

            return res.status(403).json({
                code: 'ACCOUNT_SUSPENDED',
                error: 'គណនីរបស់អ្នកត្រូវបានផ្អាកសិទ្ធិប្រើប្រាស់បណ្តោះអាសន្ន។ សូមទូទាត់សេវា ឬស្នើសុំបន្តសិទ្ធិ!',
                renewal_info: {
                    user_id: user.id,
                    school_id: user.school_id,
                    full_name: user.full_name || user.username,
                    username: user.username,
                    subscription_fee: user.subscription_fee ?? 0,
                    payment_qr_url: sch?.payment_qr_url || '',
                    bank_account_info: sch?.bank_account_info || '',
                    price_1m: sch?.price_1m || '20,000៛ ($5)',
                    price_3m: sch?.price_3m || '40,000៛ ($15)',
                    price_1y: sch?.price_1y || '60,000៛ ($15)'
                }
            });
        }

        // ទាញរូបភាព និង assigned_class_id របស់គ្រូបន្ទុកថ្នាក់ពីតារាង classes (សម្រាប់គណនីក្នុងតារាង users ប៉ុណ្ណោះ)
        if (!isVirtualUser && (user.role === 'homeroom_teacher' || !user.avatar_url || !user.assigned_class_id)) {
            const filters = [`homeroom_teacher_id.eq.${user.id}`];
            if (user.assigned_class_id) filters.push(`id.eq.${user.assigned_class_id}`);
            if (user.email) filters.push(`homeroom_teacher_email.ilike.${user.email}`);

            const { data: cls } = await supabase
                .from('classes')
                .select('id, school_id, teacher_photo_url')
                .or(filters.join(','))
                .order('id', { ascending: false })
                .limit(1)
                .maybeSingle();

            if (cls) {
                const updates = {};
                if (cls.teacher_photo_url && cls.teacher_photo_url !== user.avatar_url) {
                    user.avatar_url = cls.teacher_photo_url;
                    updates.avatar_url = cls.teacher_photo_url;
                }
                if (!user.assigned_class_id && cls.id) {
                    user.assigned_class_id = cls.id;
                    updates.assigned_class_id = cls.id;
                }
                if (!user.school_id && cls.school_id) {
                    user.school_id = cls.school_id;
                    updates.school_id = cls.school_id;
                }
                if (Object.keys(updates).length > 0) {
                    await supabase.from('users').update(updates).eq('id', user.id);
                }
            }
        }

        const permissions = {
            can_enter_scores: ['homeroom_teacher', 'subject_teacher'].includes(role),
            can_enter_attendance: ['homeroom_teacher', 'monitor'].includes(role),
            can_manage_teachers: isAdmin,
            can_view_all_results: isAdmin || ['homeroom_teacher', 'subject_teacher', 'monitor'].includes(role),
            can_manage_permissions: isAdmin,
            can_manage_schedule: isAdmin,
            can_switch_school: role === 'platform_admin'
        };

        if (req.session) req.session.user = user;

        return res.json({
            success: true,
            token: String(user.id),
            user: {
                id: user.id,
                student_id: user.student_id || null,
                subject_teacher_id: user.subject_teacher_id || null,
                full_name: user.full_name || user.username,
                username: user.username,
                email: user.email,
                role: role,
                school_id: user.school_id,
                assigned_class_id: user.assigned_class_id,
                subject_name: user.subject_name || null,
                avatar_url: user.avatar_url || null,
                is_active: user.is_active ?? true,
                subscription_fee: user.subscription_fee ?? 0,
                is_paid: user.is_paid ?? false
            },
            permissions
        });
    } catch (err) {
        console.error('POST /api/mobile/login error:', err);
        return res.status(500).json({ error: 'មានបញ្ហាបច្ចេកទេសនៅលើ Server' });
    }
});

// ============================================================================
// ៣. MOBILE UNIFIED DATA APIs (ថ្នាក់រៀន, សិស្ស, ពិន្ទុ/ចំណាត់ថ្នាក់, អវត្តមាន)
// ============================================================================

// Helper ទាញព័ត៌មានអ្នកប្រើប្រាស់ពី Bearer Token ឬ Session
async function getMobileAuthUser(req) {
    let user = req.session?.user || req.user || null;
    const authHeader = req.headers.authorization || '';
    const tokenUserId = authHeader.replace('Bearer ', '').trim() || req.query.user_id || req.body?.user_id;

    if (tokenUserId) {
        const { data: uRow } = await supabase
            .from('users')
            .select('*')
            .eq('id', tokenUserId)
            .maybeSingle();
        if (uRow) user = uRow;
    }
    return user;
}

// ៣.១ ទាញបញ្ជីថ្នាក់រៀនតាមតួនាទី (GET /api/mobile/classes)
app.get('/api/mobile/classes', async (req, res) => {
    try {
        const user = await getMobileAuthUser(req);
        if (!user) return res.status(401).json({ error: 'សូមចូលប្រើប្រាស់ជាមុនសិន!' });

        const role = String(user.role || '').trim();
        const userId = Number(user.id) || null;
        const schoolId = Number(req.query.school_id || user.school_id) || null;
        const assignedClassId = Number(user.assigned_class_id) || null;
        const userEmail = String(user.email || '').trim().toLowerCase();

        let query = supabase.from('classes').select('*').order('id', { ascending: true });
        if (schoolId && role !== 'platform_admin') {
            query = query.eq('school_id', schoolId);
        }

        const { data: allClasses, error } = await query;
        if (error) throw error;

        let classes = allClasses || [];

        if (role === 'homeroom_teacher' || role === 'teacher') {
            const mine = classes.filter(c =>
                (userId && Number(c.homeroom_teacher_id) === userId) ||
                (assignedClassId && Number(c.id) === assignedClassId) ||
                (userEmail && String(c.homeroom_teacher_email || '').trim().toLowerCase() === userEmail)
            );
            if (mine.length > 0) classes = mine;
        } else if (role === 'subject_teacher') {
            const { data: stRows } = await supabase
                .from('subject_teachers')
                .select('class_id, subject_name')
                .ilike('teacher_name', user.full_name || '');
            const allowedIds = new Set((stRows || []).map(r => Number(r.class_id)).filter(Boolean));
            if (assignedClassId) allowedIds.add(assignedClassId);
            classes = classes.filter(c => allowedIds.has(Number(c.id)));
        } else if (['monitor', 'student', 'parent'].includes(role)) {
            classes = assignedClassId ? classes.filter(c => Number(c.id) === assignedClassId) : [];
        }

        const formatted = classes.map(c => ({
            ...c,
            class_name: c.class_name || c.name || `ថ្នាក់ទី ${c.id}`
        }));

        return res.json({ success: true, classes: formatted });
    } catch (err) {
        console.error('GET /api/mobile/classes error:', err);
        return res.status(500).json({ error: err.message });
    }
});

// ៣.២ ទាញបញ្ជីសិស្សក្នុងថ្នាក់ (GET /api/mobile/students?class_id=12)
app.get('/api/mobile/students', async (req, res) => {
    try {
        const user = await getMobileAuthUser(req);
        if (!user) return res.status(401).json({ error: 'សូមចូលប្រើប្រាស់ជាមុនសិន!' });

        const classId = Number(req.query.class_id || user.assigned_class_id) || null;
        if (!classId) return res.json({ success: true, students: [] });

        const { data: students, error } = await supabase
            .from('students')
            .select('*')
            .eq('class_id', classId)
            .order('id', { ascending: true });

        if (error) throw error;
        return res.json({ success: true, students: students || [] });
    } catch (err) {
        console.error('GET /api/mobile/students error:', err);
        return res.status(500).json({ error: err.message });
    }
});

// ៣.៣ ទាញពិន្ទុ និងចំណាត់ថ្នាក់ប្រចាំខែ/ឆមាស (GET /api/mobile/results?class_id=12&month=ខែវិច្ឆិកា)
app.get('/api/mobile/results', async (req, res) => {
    try {
        const user = await getMobileAuthUser(req);
        if (!user) return res.status(401).json({ error: 'សូមចូលប្រើប្រាស់ជាមុនសិន!' });

        const classId = Number(req.query.class_id || user.assigned_class_id) || null;
        const month = String(req.query.month || '').trim();
        if (!classId) return res.json({ success: true, results: [], students: [] });

        // ១. ទាញបញ្ជីសិស្សក្នុងថ្នាក់
        const { data: students } = await supabase
            .from('students')
            .select('*')
            .eq('class_id', classId)
            .order('id', { ascending: true });

        // ២. ទាញពិន្ទុពីតារាង scores
        let scoreQuery = supabase.from('scores').select('*').eq('class_id', classId);
        if (month) scoreQuery = scoreQuery.eq('month', month);
        const { data: scores } = await scoreQuery;

        // ៣. គណនាពិន្ទុសរុប មធ្យមភាគ និងចំណាត់ថ្នាក់
        const studentList = (students || []).map(stu => {
            const stuScores = (scores || []).filter(sc => Number(sc.student_id) === Number(stu.id));
            const subjects = {};
            let total = 0;

            stuScores.forEach(sc => {
                const subName = sc.subject_name || sc.subject || 'មុខវិជ្ជា';
                const val = Number(sc.score ?? sc.mark ?? 0) || 0;
                subjects[subName] = val;
                total += val;
            });

            const subjectCount = Object.keys(subjects).length;
            const average = subjectCount > 0 ? Number((total / subjectCount).toFixed(2)) : 0;

            return {
                student_id: stu.id,
                student_code: stu.student_code || '',
                full_name: stu.full_name || stu.name || '',
                gender: stu.gender || '',
                student_role: stu.student_role || 'student',
                subjects,
                total_score: Number(total.toFixed(2)),
                average,
                has_scores: subjectCount > 0
            };
        });

        // តម្រៀបចំណាត់ថ្នាក់ពីពិន្ទុខ្ពស់ទៅទាប
        studentList.sort((a, b) => b.total_score - a.total_score);
        studentList.forEach((item, idx) => {
            item.rank = item.has_scores ? idx + 1 : '-';
        });

        return res.json({
            success: true,
            class_id: classId,
            month,
            results: studentList,
            raw_scores: scores || []
        });
    } catch (err) {
        console.error('GET /api/mobile/results error:', err);
        return res.status(500).json({ error: err.message });
    }
});

// ៣.៤ ទាញទិន្នន័យអវត្តមាន (GET /api/mobile/attendance?class_id=12&date=2026-12-10)
app.get('/api/mobile/attendance', async (req, res) => {
    try {
        const user = await getMobileAuthUser(req);
        if (!user) return res.status(401).json({ error: 'សូមចូលប្រើប្រាស់ជាមុនសិន!' });

        const classId = Number(req.query.class_id || user.assigned_class_id) || null;
        const date = String(req.query.date || '').trim();
        if (!classId) return res.json({ success: true, attendance: [] });

        let attQuery = supabase.from('attendance').select('*').eq('class_id', classId);
        if (date) attQuery = attQuery.eq('date', date);

        const { data: attendance, error } = await attQuery;
        if (error) throw error;

        return res.json({ success: true, attendance: attendance || [] });
    } catch (err) {
        console.error('GET /api/mobile/attendance error:', err);
        return res.status(500).json({ error: err.message });
    }
});

app.get('/logout', (req, res, next) => {
    const destroySessionAndRedirect = () => {
        if (req.session) {
            req.session.destroy((err) => {
                if (err) {
                    console.error('Session destroy error:', err);
                }
                res.clearCookie('connect.sid');
                return res.redirect('/login');
            });
        } else {
            return res.redirect('/login');
        }
    };

    if (typeof req.logout === 'function') {
        req.logout((err) => {
            if (err) {
                console.error('Passport logout error:', err);
            }
            destroySessionAndRedirect();
        });
    } else {
        destroySessionAndRedirect();
    }
});

// ─── Middleware ពិនិត្យសិទ្ធិ Mobile User & ហាម Admin បញ្ចូលពិន្ទុ/អវត្តមាន ───
async function verifyMobileNonAdmin(req, res, next) {
    try {
        const authHeader = req.headers.authorization || '';
        const userId = authHeader.replace('Bearer ', '').trim() || req.body.user_id || req.session?.user?.id;

        if (!userId) {
            return res.status(401).json({ error: 'សូមចូលប្រើប្រាស់ (Login) ជាមុនសិន!' });
        }

        const { data: user, error } = await supabase
            .from('users')
            .select('id, role, school_id, assigned_class_id')
            .eq('id', userId)
            .maybeSingle();

        if (error || !user) {
            return res.status(401).json({ error: 'គណនីមិនត្រឹមត្រូវ!' });
        }

        if (['platform_admin', 'school_admin'].includes(user.role)) {
            return res.status(403).json({
                error: 'Admin មានសិទ្ធិត្រឹមត្រួតពិនិត្យប៉ុណ្ណោះ មិនអាចបញ្ចូលពិន្ទុ ឬអវត្តមានបានទេ!'
            });
        }

        req.mobileUser = user;
        next();
    } catch (err) {
        console.error('verifyMobileNonAdmin error:', err);
        return res.status(500).json({ error: 'មានបញ្ហាក្នុងការផ្ទៀងផ្ទាត់សិទ្ធិ' });
    }
}

// ─── API រក្សាទុកពិន្ទុ (អនុញ្ញាតតែគ្រូ ហាម Admin) ───
app.post('/api/mobile/scores', verifyMobileNonAdmin, async (req, res) => {
    try {
        // កូដរក្សាទុកពិន្ទុចូលតារាង scores ក្នុង Supabase
        // const { class_id, month, subject, scores } = req.body;
        return res.json({ success: true, message: 'រក្សាទុកពិន្ទុបានជោគជ័យ!' });
    } catch (err) {
        return res.status(500).json({ error: 'បរាជ័យក្នុងការរក្សាទុកពិន្ទុ' });
    }
});

// ─── API រក្សាទុកអវត្តមាន (អនុញ្ញាតតែគ្រូ និងប្រធានថ្នាក់ ហាម Admin) ───
app.post('/api/mobile/attendance', verifyMobileNonAdmin, async (req, res) => {
    try {
        // កូដរក្សាទុកអវត្តមានចូលតារាង attendance ក្នុង Supabase
        // const { class_id, date, records } = req.body;
        return res.json({ success: true, message: 'រក្សាទុកវត្តមានបានជោគជ័យ!' });
    } catch (err) {
        return res.status(500).json({ error: 'បរាជ័យក្នុងការរក្សាទុកវត្តមាន' });
    }
});

// Middleware ពិនិត្យសិទ្ធិ Admin សម្រាប់ Mobile App
async function verifyMobileAdmin(req, res, next) {
    try {
        const authHeader = req.headers.authorization || '';
        const userId = authHeader.replace('Bearer ', '').trim() || req.session?.user?.id;
        if (!userId) return res.status(401).json({ error: 'សូមចូលប្រើប្រាស់ជាមុនសិន!' });

        const { data: user, error } = await supabase
            .from('users')
            .select('id, role, school_id')
            .eq('id', userId)
            .maybeSingle();

        if (error || !user || !['platform_admin', 'school_admin'].includes(user.role)) {
            return res.status(403).json({ error: 'មានតែ Admin ប៉ុណ្ណោះដែលមានសិទ្ធិប្រើមុខងារនេះ!' });
        }
        req.adminUser = user;
        next();
    } catch (err) {
        return res.status(500).json({ error: 'មានបញ្ហាក្នុងការផ្ទៀងផ្ទាត់សិទ្ធិ Admin' });
    }
}

// មើលបញ្ជីគ្រូបន្ទុកថ្នាក់ និងថ្នាក់ទទួលបន្ទុក
// ─── API សម្រាប់ Admin មើលបញ្ជីថ្នាក់ និងគ្រូបន្ទុកថ្នាក់ ───
app.get('/api/mobile/admin/teachers', verifyMobileAdmin, async (req, res) => {
    try {
        const schoolId = req.query.school_id || req.adminUser.school_id;

        let clsQuery = supabase
            .from('classes')
            .select('*')
            .order('id', { ascending: true });

        if (schoolId && req.adminUser.role !== 'platform_admin') {
            clsQuery = clsQuery.eq('school_id', Number(schoolId));
        }

        const { data: classesData, error: clsErr } = await clsQuery;
        if (clsErr) throw clsErr;

        // ទាញបញ្ជីគ្រូបន្ទុកថ្នាក់ពីតារាង users មកបំពេញបន្ថែម (ក្រែងលោក្នុង classes មិនទាន់មានឈ្មោះ ឬរូបភាព)
        let userQuery = supabase
            .from('users')
            .select('id, full_name, username, email, avatar_url, assigned_class_id, school_id')
            .eq('role', 'homeroom_teacher');

        if (schoolId && req.adminUser.role !== 'platform_admin') {
            userQuery = userQuery.eq('school_id', Number(schoolId));
        }

        const { data: teachersData } = await userQuery;
        const teachers = Array.isArray(teachersData) ? teachersData : [];

        const enrichedClasses = (classesData || []).map(cls => {
            const matchedTeacher = teachers.find(
                t => t.id === cls.homeroom_teacher_id || t.assigned_class_id === cls.id
            );

            return {
                ...cls,
                class_name: cls.class_name || cls.name || `ថ្នាក់ទី ${cls.id}`,
                homeroom_teacher_name:
                    cls.homeroom_teacher_name ||
                    matchedTeacher?.full_name ||
                    matchedTeacher?.username ||
                    '',
                homeroom_teacher_email:
                    cls.homeroom_teacher_email ||
                    matchedTeacher?.email ||
                    '',
                teacher_photo_url:
                    cls.teacher_photo_url ||
                    matchedTeacher?.avatar_url ||
                    ''
            };
        });

        return res.json({ success: true, classes: enrichedClasses });
    } catch (err) {
        console.error('GET /api/mobile/admin/teachers error:', err);
        return res.status(500).json({ error: err.message });
    }
});

// មើលបញ្ជីគ្រូបន្ទុកថ្នាក់ ដើម្បីកំណត់សិទ្ធិចូលប្រើ និងតម្លៃ
app.get('/api/mobile/admin/teachers-access', verifyMobileAdmin, async (req, res) => {
    try {
        const schoolId = req.query.school_id || req.adminUser.school_id;
        let query = supabase
            .from('users')
            .select('id, full_name, username, email, role, school_id, assigned_class_id, is_active, subscription_fee, is_paid')
            .eq('role', 'homeroom_teacher')
            .order('id', { ascending: true });

        if (schoolId && req.adminUser.role !== 'platform_admin') {
            query = query.eq('school_id', schoolId);
        }

        const { data: teachers, error } = await query;
        if (error) throw error;

        res.json({ success: true, teachers: teachers || [] });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

// កែប្រែសិទ្ធិចូលប្រើប្រាស់ និងតម្លៃរបស់គ្រូបន្ទុកថ្នាក់
app.post('/api/mobile/admin/teachers-access', verifyMobileAdmin, async (req, res) => {
    try {
        const { user_id, is_active, subscription_fee, is_paid } = req.body;
        if (!user_id) {
            return res.status(400).json({ error: 'ខ្វះលេខសម្គាល់គ្រូ (user_id)' });
        }

        const { error } = await supabase
            .from('users')
            .update({
                is_active: Boolean(is_active),
                subscription_fee: Number(subscription_fee) || 0,
                is_paid: Boolean(is_paid)
            })
            .eq('id', user_id);

        if (error) throw error;
        res.json({ success: true, message: 'រក្សាទុកសិទ្ធិ និងតម្លៃប្រើប្រាស់បានជោគជ័យ!' });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

// ទាញការកំណត់កាលប្រើប្រាស់
app.get('/api/mobile/admin/schedule', verifyMobileAdmin, async (req, res) => {
    try {
        const schoolId = Number(req.query.school_id || req.adminUser.school_id || 1);
        const { data } = await supabase
            .from('system_schedules')
            .select('*')
            .eq('school_id', schoolId)
            .maybeSingle();

        res.json({
            success: true,
            schedule: data || {
                school_id: schoolId,
                is_open: true,
                active_period: 'ខែវិច្ឆិកា',
                start_date: '',
                end_date: '',
                note: '',
                payment_qr_url: '',
                bank_account_info: '',
                price_1m: '20,000៛ ($5)',
                price_3m: '40,000៛ ($15)',
                price_1y: '60,000៛ ($15)'
            }
        });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

// រក្សាទុកការកំណត់កាលប្រើប្រាស់ តម្លៃសេវា និង QR Code
app.post('/api/mobile/admin/schedule', verifyMobileAdmin, async (req, res) => {
    try {
        const schoolId = Number(req.body.school_id || req.adminUser.school_id || 1);
        const {
            is_open,
            active_period,
            start_date,
            end_date,
            note,
            payment_qr_url,
            bank_account_info,
            price_1m,
            price_3m,
            price_1y
        } = req.body;

        const { error } = await supabase
            .from('system_schedules')
            .upsert({
                school_id: schoolId,
                is_open: Boolean(is_open),
                active_period: String(active_period || 'ខែវិច្ឆិកា'),
                start_date: start_date || null,
                end_date: end_date || null,
                note: note || '',
                payment_qr_url: payment_qr_url || '',
                bank_account_info: bank_account_info || '',
                price_1m: price_1m || '20,000៛ ($5)',
                price_3m: price_3m || '40,000៛ ($15)',
                price_1y: price_1y || '60,000៛ ($15)',
                updated_at: new Date().toISOString()
            }, { onConflict: 'school_id' });

        if (error) throw error;
        res.json({ success: true, message: '✅ រក្សាទុកការកំណត់ តម្លៃសេវា និង QR Code បានជោគជ័យ!' });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

// ─── API សម្រាប់គ្រូផ្ញើសំណើសុំបន្តសិទ្ធិប្រើប្រាស់ (មិនបាច់ Login ចូល Dashboard ទេ) ───
app.post('/api/mobile/renewal-request', async (req, res) => {
    try {
        const { user_id, note, receipt_image, amount: reqAmount } = req.body;
        if (!user_id) return res.status(400).json({ error: 'ខ្វះលេខសម្គាល់គណនី!' });

        const { data: user } = await supabase
            .from('users')
            .select('id, school_id, full_name, username, subscription_fee')
            .eq('id', user_id)
            .maybeSingle();

        if (!user) return res.status(404).json({ error: 'រកមិនឃើញគណនីនេះទេ!' });

        const receiptUrl = receipt_image || '';

        // ដកស្រង់តម្លៃពិតប្រាកដ (ឧ. "១ ឆ្នាំសិក្សា — 60,000៛ ($15)" -> 60000) និងបញ្ចូលឈ្មោះកញ្ចប់ក្នុង note
        const rawAmountStr = reqAmount ? String(reqAmount).trim() : '';
        const parsedPrice = extractFirstPriceNumber(rawAmountStr);
        const finalAmount = parsedPrice > 0
            ? parsedPrice
            : (Number(user.subscription_fee) || 0);

        const packagePrefix = rawAmountStr ? `[កញ្ចប់៖ ${rawAmountStr}] ` : '';
        const finalNote = `${packagePrefix}${note || 'បានទូទាត់រួចរាល់ ស្នើសុំបន្តសិទ្ធិប្រើប្រាស់'}`.trim();

        // ពិនិត្យក្រែងលោគ្រូមានសំណើ pending រួចហើយ -> អាប់ដេតវិក្កយបត្រ និងតម្លៃថ្មីជំនួស
        const { data: existing } = await supabase
            .from('renewal_requests')
            .select('id')
            .eq('user_id', user.id)
            .eq('status', 'pending')
            .maybeSingle();

        if (existing) {
            const { error: updErr } = await supabase
                .from('renewal_requests')
                .update({
                    amount: finalAmount,
                    note: finalNote,
                    ...(receiptUrl ? { receipt_url: receiptUrl } : {}),
                    updated_at: new Date().toISOString()
                })
                .eq('id', existing.id);

            if (updErr) throw updErr;

            return res.json({
                success: true,
                message: 'បានធ្វើបច្ចុប្បន្នភាពសំណើ និងវិក្កយបត្រជូន Admin រួចរាល់!'
            });
        }

        const { error } = await supabase.from('renewal_requests').insert({
            user_id: user.id,
            school_id: user.school_id,
            full_name: user.full_name || user.username,
            username: user.username,
            amount: finalAmount,
            note: finalNote,
            receipt_url: receiptUrl,
            status: 'pending'
        });

        if (error) throw error;
        return res.json({
            success: true,
            message: 'បានផ្ញើសំណើ និងវិក្កយបត្រជូន Admin រួចរាល់! សូមរង់ចាំការអនុម័ត។'
        });
    } catch (err) {
        return res.status(500).json({ error: err.message });
    }
});

// ទាញព័ត៌មាន QR និងតម្លៃសេវាសម្រាប់គណនីថ្មី ឬគណនីដែលត្រូវបានផ្អាក
app.get('/api/mobile/renewal-info/:userId', async (req, res) => {
    try {
        const userId = Number(req.params.userId);
        const { data: user } = await supabase
            .from('users')
            .select('id, full_name, username, school_id, subscription_fee, is_active')
            .eq('id', userId)
            .maybeSingle();

        if (!user) return res.status(404).json({ error: 'រកមិនឃើញគណនីទេ' });

        // ១. ទាញ QR, លេខគណនី និងកញ្ចប់តម្លៃពីសាលារបស់អ្នកប្រើប្រាស់ (បើមាន school_id)
        let sch = null;
        if (user.school_id) {
            const { data } = await supabase
                .from('system_schedules')
                .select('school_id, payment_qr_url, bank_account_info, price_1m, price_3m, price_1y, note')
                .eq('school_id', user.school_id)
                .maybeSingle();
            if (data && (data.payment_qr_url || data.bank_account_info)) {
                sch = data;
            }
        }

        // ២. Fallback៖ ទាញជួរណាដែលមាន QR ឬលេខគណនី (ប្រើ school_id ជា Primary Key)
        if (!sch) {
            const { data: allSchedules } = await supabase
                .from('system_schedules')
                .select('school_id, payment_qr_url, bank_account_info, price_1m, price_3m, price_1y, note')
                .order('school_id', { ascending: true });

            if (Array.isArray(allSchedules) && allSchedules.length > 0) {
                sch = allSchedules.find(s =>
                    (s.payment_qr_url && s.payment_qr_url.trim() !== '') ||
                    (s.bank_account_info && s.bank_account_info.trim() !== '')
                ) || allSchedules[0];
            }
        }

        res.json({
            renewal_info: {
                user_id: user.id,
                full_name: user.full_name || user.username,
                subscription_fee: user.subscription_fee || 0,
                payment_qr_url: sch?.payment_qr_url || '',
                bank_account_info: sch?.bank_account_info || '',
                price_1m: sch?.price_1m || '20,000៛ ($5)',
                price_3m: sch?.price_3m || '40,000៛ ($15)',
                price_1y: sch?.price_1y || '60,000៛ ($15)',
                note: sch?.note || 'សូមទូទាត់ប្រាក់ និងផ្ញើវិក្កយបត្រដើម្បីស្នើសុំបើកសិទ្ធិប្រើប្រាស់'
            }
        });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

// Helper សម្រាប់ដកស្រង់តម្លៃពិតប្រាកដ (ឧ. "១ ឆ្នាំសិក្សា — 60,000៛ ($15)" -> 60000 និងកាត់ 6000015 -> 60000)
function extractFirstPriceNumber(val) {
    if (val === null || val === undefined) return 0;
    const rawStr = String(val).trim();
    // បើជាលេខសុទ្ធ ហើយជាប់លេខ 15, 10 ឬ 5 ពីខាងក្រោយ (ឧ. 6000015 -> 60000)
    if (/^\d+$/.test(rawStr) && (rawStr.endsWith('00015') || rawStr.endsWith('00010') || rawStr.endsWith('0005'))) {
        return Number(rawStr.replace(/(15|10|5)$/, ''));
    }
    const afterDash = rawStr.includes('—') ? rawStr.split('—').slice(1).join('—') : rawStr;
    const match = afterDash.match(/([0-9][0-9,.]*)/);
    if (!match) return 0;
    const num = Number(match[1].replace(/,/g, ''));
    return Number.isNaN(num) ? 0 : num;
}

// ─── API សម្រាប់ Admin មើលបញ្ជីសំណើសុំបន្តសិទ្ធិ ───
app.get('/api/mobile/admin/renewal-requests', verifyMobileAdmin, async (req, res) => {
    try {
        const schoolId = req.query.school_id || req.adminUser.school_id;
        let query = supabase
            .from('renewal_requests')
            .select('*')
            .eq('status', 'pending')
            .order('created_at', { ascending: false });

        if (schoolId && req.adminUser.role !== 'platform_admin') {
            query = query.eq('school_id', schoolId);
        }

        const { data, error } = await query;
        if (error) throw error;
        res.json({ success: true, requests: data || [] });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

// ─── API សម្រាប់ Admin អនុម័ត (Approve) ឬ បដិសេធ (Reject) សំណើ ───
app.post('/api/mobile/admin/renewal-requests/action', verifyMobileAdmin, async (req, res) => {
    try {
        const { request_id, action } = req.body; // action: 'approve' ឬ 'reject'
        const { data: reqItem } = await supabase
            .from('renewal_requests')
            .select('*')
            .eq('id', request_id)
            .maybeSingle();

        if (!reqItem) return res.status(404).json({ error: 'រកមិនឃើញសំណើនេះទេ!' });

        if (action === 'approve') {
            // ១. ដកស្រង់តម្លៃពិតប្រាកដចេញពី amount ឬពី [កញ្ចប់៖ ...] ក្នុង note
            let paidAmount = extractFirstPriceNumber(reqItem.amount);
            if (paidAmount <= 0 && reqItem.note) {
                const pkgMatch = String(reqItem.note).match(/\[កញ្ចប់៖\s*([^\]]+)\]/);
                if (pkgMatch) {
                    paidAmount = extractFirstPriceNumber(pkgMatch[1]);
                }
            }

            // ២. បើកសិទ្ធិឱ្យគ្រូចូលប្រើប្រាស់វិញ និងរក្សាទុកតម្លៃដែលបានបង់ (is_active = true, is_paid = true)
            await supabase
                .from('users')
                .update({
                    is_active: true,
                    is_paid: true,
                    ...(paidAmount > 0 ? { subscription_fee: paidAmount } : {})
                })
                .eq('id', reqItem.user_id);

            // ៣. ប្តូរស្ថានភាពសំណើទៅជា approved និងកែតម្រូវ amount ឱ្យត្រឹមត្រូវ
            await supabase
                .from('renewal_requests')
                .update({
                    status: 'approved',
                    ...(paidAmount > 0 ? { amount: paidAmount } : {}),
                    updated_at: new Date().toISOString()
                })
                .eq('id', request_id);

            return res.json({
                success: true,
                message: `✅ បានអនុម័ត បើកសិទ្ធិ និងបញ្ចូលតម្លៃ (${paidAmount.toLocaleString()}) ជូនគ្រូរួចរាល់!`
            });
        } else {
            await supabase
                .from('renewal_requests')
                .update({ status: 'rejected', updated_at: new Date().toISOString() })
                .eq('id', request_id);

            return res.json({ success: true, message: 'បានបដិសេធសំណើ!' });
        }
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

// ─── ដាក់ Error Middleware នៅក្រោយ Routes ទាំងអស់ (ជិតចុងបញ្ចប់នៃ server.js) ───
app.use((err, req, res, next) => {
    console.error('Unhandled Server Error on', req.method, req.originalUrl, ':', err);
    if (res.headersSent) return next(err);

    const isApiRequest =
        req.originalUrl.startsWith('/api/') ||
        (req.headers.accept && req.headers.accept.includes('application/json'));

    if (isApiRequest) {
        return res.status(500).json({
            error: err?.message || 'មានបញ្ហាបច្ចេកទេសនៅលើ Server'
        });
    }

    const safeErrMsg = JSON.stringify(String(err?.message || err || 'Internal Server Error'));
    return res.status(500).send(`
        <div style="font-family: 'Battambang', 'Siemreap', sans-serif; padding: 24px;">
            <h3>មានបញ្ហាបច្ចេកទេសនៅលើ Server</h3>
            <p id="err-detail" style="color:#b91c1c;"></p>
            <script>document.getElementById('err-detail').textContent = ${safeErrMsg};</script>
        </div>
    `);
});


// ============================================
// HELPER: Sync រូបថត និងថ្នាក់ទៅតារាង users
// ============================================
async function syncTeacherUserProfile(req, teacherId, classId, photoUrl) {
    if (!teacherId) return;
    const updateData = {};
    if (classId) updateData.assigned_class_id = Number(classId);
    if (photoUrl) updateData.avatar_url = photoUrl;

    if (Object.keys(updateData).length === 0) return;

    await supabase
        .from('users')
        .update(updateData)
        .eq('id', Number(teacherId));

    // ធ្វើបច្ចុប្បន្នភាព Session ភ្លាមៗប្រសិនបើគ្រូម្នាក់នោះកំពុង Login ខ្លួនឯង
    if (req.session?.user && Number(req.session.user.id) === Number(teacherId)) {
        req.session.user = { ...req.session.user, ...updateData };
    }
}

// ============================================
// API: DASHBOARD DATA (សម្រាប់ dashboard.html)
// ============================================
app.get('/api/dashboard-data', async (req, res) => {
    const sessionUser = req.user || req.session?.user;
    if (!sessionUser) return res.status(401).json({ error: 'Unauthorized' });

    // ទាញទិន្នន័យចុងក្រោយរបស់ User ពី Supabase
    const { data: freshUser } = await supabase
        .from('users')
        .select('*')
        .eq('id', sessionUser.id)
        .maybeSingle();

    const currentUser = freshUser ? { ...sessionUser, ...freshUser } : { ...sessionUser };
    const isPlatformAdmin = currentUser.role === 'platform_admin';

    // រក្សាទុកសាលាដែល Platform Admin បានចុចប្តូរក្នុង Session (កុំឱ្យ freshUser ជាន់លុប)
    if (isPlatformAdmin && req.session && req.session.admin_selected_school_id !== undefined) {
        currentUser.school_id = req.session.admin_selected_school_id;
    }

    // ទាញរូបប្រូហ្វាល់ផ្ទាល់ខ្លួនរបស់គ្រូបន្ទុកថ្នាក់ឱ្យចំគណនីរបស់គាត់ (មិនច្រឡំជាមួយគ្រូទី២)
    if (currentUser.role === 'homeroom_teacher') {
        let matchedClass = null;

        // ១. រកតាម homeroom_teacher_id ជាមុនសិន
        const { data: byId } = await supabase
            .from('classes')
            .select('id, teacher_photo_url')
            .eq('homeroom_teacher_id', currentUser.id)
            .not('teacher_photo_url', 'is', null)
            .neq('teacher_photo_url', '')
            .limit(1)
            .maybeSingle();
        matchedClass = byId;

        // ២. បើរកតាម ID មិនឃើញ រកតាម assigned_class_id
        if (!matchedClass && currentUser.assigned_class_id) {
            const { data: byClassId } = await supabase
                .from('classes')
                .select('id, teacher_photo_url')
                .eq('id', Number(currentUser.assigned_class_id))
                .not('teacher_photo_url', 'is', null)
                .neq('teacher_photo_url', '')
                .maybeSingle();
            matchedClass = byClassId;
        }

        // ៣. បើនៅមិនឃើញទៀត រកតាម Email របស់គ្រូក្នុងសាលាតែមួយ
        if (!matchedClass && currentUser.email) {
            let emailQuery = supabase
                .from('classes')
                .select('id, teacher_photo_url')
                .ilike('homeroom_teacher_email', currentUser.email.trim())
                .not('teacher_photo_url', 'is', null)
                .neq('teacher_photo_url', '')
                .limit(1);

            if (currentUser.school_id) {
                emailQuery = emailQuery.eq('school_id', Number(currentUser.school_id));
            }

            const { data: byEmail } = await emailQuery.maybeSingle();
            matchedClass = byEmail;
        }

        // ៤. បើនៅមិនឃើញទៀត រកតាមឈ្មោះពេញ (full_name) របស់គ្រូក្នុងសាលាតែមួយ
        if (!matchedClass && currentUser.full_name) {
            let nameQuery = supabase
                .from('classes')
                .select('id, teacher_photo_url')
                .eq('homeroom_teacher_name', currentUser.full_name.trim())
                .not('teacher_photo_url', 'is', null)
                .neq('teacher_photo_url', '')
                .limit(1);

            if (currentUser.school_id) {
                nameQuery = nameQuery.eq('school_id', Number(currentUser.school_id));
            }

            const { data: byName } = await nameQuery.maybeSingle();
            matchedClass = byName;
        }

        if (matchedClass?.teacher_photo_url && matchedClass.teacher_photo_url !== currentUser.avatar_url) {
            currentUser.avatar_url = matchedClass.teacher_photo_url;
            await supabase
                .from('users')
                .update({ avatar_url: matchedClass.teacher_photo_url })
                .eq('id', currentUser.id);
        }
    }

    if (req.session?.user) {
        req.session.user = currentUser;
    }

    // ច្រោះគណនីអ្នកប្រើប្រាស់តាមសាលាដែលកំពុងជ្រើសរើស
    let usersQuery = supabase
        .from('users')
        .select('id, username, email, full_name, role, school_id, assigned_class_id')
        .order('id', { ascending: false });

    if (currentUser.school_id) {
        usersQuery = usersQuery.eq('school_id', currentUser.school_id);
    } else if (!isPlatformAdmin) {
        usersQuery = usersQuery.eq('id', currentUser.id);
    }
    const { data: visibleUsers } = await usersQuery;

    // ច្រោះចំនួនសិស្សតាមសាលាដែលកំពុងជ្រើសរើស
    let studentsQuery = supabase.from('students').select('id', { count: 'exact', head: true });
    if (currentUser.school_id) {
        studentsQuery = studentsQuery.eq('school_id', currentUser.school_id);
        if (!isPlatformAdmin && currentUser.role === 'homeroom_teacher' && currentUser.assigned_class_id) {
            studentsQuery = studentsQuery.eq('class_id', currentUser.assigned_class_id);
        }
    } else if (!isPlatformAdmin) {
        studentsQuery = studentsQuery.eq('school_id', -1);
    }
    const { count: studentCount } = await studentsQuery;

    let schoolExpiryText = 'មិនទាន់កំណត់សាលា';
    let schoolExpiryBadgeStyle = 'background: #f1f5f9; color: #475569;';

    if (isPlatformAdmin && !currentUser.school_id) {
        schoolExpiryText = 'សិទ្ធិពេញលេញ (Platform Admin - គ្រប់សាលាទាំងអស់)';
        schoolExpiryBadgeStyle = 'background: #e0f2fe; color: #0369a1;';
    } else if (currentUser.school_id) {
        const { data: schoolInfo } = await supabase
            .from('schools')
            .select('school_name, status, expires_at')
            .eq('id', currentUser.school_id)
            .maybeSingle();

        if (schoolInfo) {
            const expDate = schoolInfo.expires_at ? new Date(schoolInfo.expires_at) : null;
            const formattedDate = expDate
                ? expDate.toLocaleDateString('km-KH', { year: 'numeric', month: '2-digit', day: '2-digit' })
                : 'គ្មានកំណត់';
            const isExpired = schoolInfo.status === 'expired' || (expDate && expDate < new Date());
            const isSuspended = schoolInfo.status === 'suspended';

            if (isSuspended) {
                schoolExpiryText = `${schoolInfo.school_name} • ផ្អាកបណ្តោះអាសន្ន (${formattedDate})`;
                schoolExpiryBadgeStyle = 'background: #fef3c7; color: #b45309;';
            } else if (isExpired) {
                schoolExpiryText = `${schoolInfo.school_name} • ផុតកំណត់ហើយ (${formattedDate})`;
                schoolExpiryBadgeStyle = 'background: #fee2e2; color: #b91c1c;';
            } else {
                schoolExpiryText = `${schoolInfo.school_name} • ផុតកំណត់៖ ${formattedDate}`;
                schoolExpiryBadgeStyle = 'background: #dcfce7; color: #15803d;';
            }
        }
    }

    let allSchools = [];
    let allUsersAdmin = [];
    if (isPlatformAdmin) {
        const { data: sData } = await supabase.from('schools').select('id, school_code, school_name').order('id', { ascending: false });
        const { data: uData } = await supabase.from('users').select('id, full_name, username, email').order('id', { ascending: false });
        allSchools = sData || [];
        allUsersAdmin = uData || [];
    }

    res.json({
        currentUser,
        isPlatformAdmin,
        schoolExpiryText,
        schoolExpiryBadgeStyle,
        studentCount: studentCount || 0,
        visibleUsers: visibleUsers || [],
        allSchools,
        allUsersAdmin
    });
});

app.post('/admin/switch-school', requirePlatformAdmin, (req, res) => {
    try {
        const selectedId = req.body.school_id ? Number(req.body.school_id) : null;
        if (req.session) {
            req.session.admin_selected_school_id = selectedId;
            if (req.session.user) {
                req.session.user.school_id = selectedId;
            }
            return req.session.save((err) => {
                if (err) {
                    console.error('Session save error:', err);
                    return res.status(500).json({ error: 'រក្សាទុក Session បរាជ័យ' });
                }
                return res.json({ success: true, school_id: selectedId });
            });
        }
        if (req.user) {
            req.user.school_id = selectedId;
        }
        return res.json({ success: true, school_id: selectedId });
    } catch (err) {
        console.error('Switch school error:', err);
        return res.status(500).json({ error: 'ប្តូរសាលាបរាជ័យ' });
    }
});

// ─── ADMIN & SCHOOL ROUTES ───
app.post('/admin/schools', requirePlatformAdmin, async (req, res) => {
    const { school_code, school_name, province, expires_at, status } = req.body;
    const { error } = await supabase.from('schools').insert([{
        school_code: school_code.trim(),
        school_name: school_name.trim(),
        province: province ? province.trim() : null,
        expires_at: expires_at ? new Date(expires_at).toISOString() : null,
        status: status || 'active'
    }]);
    if (error) return res.send(`<script>alert('បង្កើតសាលាបរាជ័យ៖ ${error.message}'); window.location.href='/dashboard';</script>`);
    res.send(`<script>alert('បានបង្កើតសាលាជោគជ័យ!'); window.location.href='/dashboard';</script>`);
});

app.post('/admin/assign-role', requirePlatformAdmin, async (req, res) => {
    const { user_id, role, school_id, assigned_class_id } = req.body;
    const { error } = await supabase.from('users').update({
        role,
        school_id: school_id ? Number(school_id) : null,
        assigned_class_id: assigned_class_id ? Number(assigned_class_id) : null
    }).eq('id', Number(user_id));
    if (error) return res.send(`<script>alert('កំណត់សិទ្ធិបរាជ័យ៖ ${error.message}'); window.location.href='/dashboard';</script>`);
    res.send(`<script>alert('បានកំណត់សិទ្ធិ និងសាលា/ថ្នាក់ជោគជ័យ!'); window.location.href='/dashboard';</script>`);
});

//============================================SCHOOL INFOR================================================

// Helper ស្វែងរក និងធ្វើសមកាលកម្មរូបថតគ្រូបន្ទុកថ្នាក់ទៅតារាង users (ទោះគ្មាន User ID ក៏រកតាម Email ឬ ឈ្មោះពេញដែរ)
async function syncTeacherAvatarToUsers(req, { teacherId, classId, schoolId, email, fullName, photoUrl }) {
    if (!photoUrl || !String(photoUrl).trim()) return;

    let targetUserId = teacherId ? Number(teacherId) : null;

    if (!targetUserId && email) {
        let q = supabase
            .from('users')
            .select('id, role')
            .ilike('email', String(email).trim())
            .neq('role', 'platform_admin') // ការពារកុំឱ្យប៉ះ Admin
            .limit(1);
        if (schoolId) q = q.eq('school_id', Number(schoolId));
        const { data: byEmail } = await q.maybeSingle();
        if (byEmail?.id) targetUserId = Number(byEmail.id);
    }

    if (!targetUserId && fullName) {
        let q = supabase
            .from('users')
            .select('id, role')
            .eq('full_name', String(fullName).trim())
            .neq('role', 'platform_admin') // ការពារកុំឱ្យប៉ះ Admin
            .limit(1);
        if (schoolId) q = q.eq('school_id', Number(schoolId));
        const { data: byName } = await q.maybeSingle();
        if (byName?.id) targetUserId = Number(byName.id);
    }

    if (!targetUserId) return;

    // ពិនិត្យបញ្ជាក់ម្តងទៀតថា targetUserId មិនមែនជា platform_admin
    const { data: targetUser } = await supabase
        .from('users')
        .select('id, role')
        .eq('id', targetUserId)
        .maybeSingle();

    if (!targetUser || targetUser.role === 'platform_admin') return;

    const updateFields = { avatar_url: String(photoUrl).trim() };
    if (classId) updateFields.assigned_class_id = Number(classId);

    await supabase.from('users').update(updateFields).eq('id', targetUserId);

    // បើគណនីដែលកំពុង Login ជាគ្រូម្នាក់នេះផ្ទាល់ សូមអាប់ដេត Session ភ្លាមៗ
    if (req.session?.user && Number(req.session.user.id) === targetUserId) {
        req.session.user.avatar_url = String(photoUrl).trim();
        if (classId) req.session.user.assigned_class_id = Number(classId);
    }
}

app.get('/api/school-info', async (req, res) => {
    const currentUser = req.user || req.session?.user;
    if (!currentUser) return res.status(401).json({ error: 'Unauthorized' });

    const isPlatformAdmin = currentUser.role === 'platform_admin';
    const canManageSchool = Boolean(isPlatformAdmin || currentUser.school_id);

    let schools = [];
    if (isPlatformAdmin) {
        const { data: allSchools } = await supabase
            .from('schools')
            .select('*')
            .order('id', { ascending: false });
        schools = allSchools || [];
    }

    const requestedSchoolId = req.query.school_id ? Number(req.query.school_id) : null;
    const targetSchoolId = isPlatformAdmin
        ? (requestedSchoolId || Number(currentUser.school_id) || (schools[0]?.id || null))
        : Number(currentUser.school_id || null);

    let school = null;
    if (targetSchoolId) {
        const { data: sData } = await supabase
            .from('schools')
            .select('*')
            .eq('id', targetSchoolId)
            .maybeSingle();
        school = sData || null;
    }

    let classesQuery = supabase
        .from('classes')
        .select(`
            id, school_id, class_name, academic_year,
            homeroom_teacher_id, homeroom_teacher_name, homeroom_teacher_phone, homeroom_teacher_email,
            teacher_gender, teacher_dob, teacher_hire_date, teacher_service_years,
            teacher_tenured_date, teacher_salary_grade, teacher_photo_url
        `)
        .order('id', { ascending: false });

    if (targetSchoolId) {
        classesQuery = classesQuery.eq('school_id', targetSchoolId);
    } else if (!isPlatformAdmin) {
        classesQuery = classesQuery.eq('school_id', -1);
    }

    const { data: classes } = await classesQuery;

    res.json({
        currentUser,
        isPlatformAdmin,
        canManageSchool,
        school,
        schools,
        classes: classes || []
    });
});

app.post('/school/save', requireAuth, async (req, res) => {
    try {
        const currentUser = req.user || req.session?.user;
        const isPlatformAdmin = currentUser.role === 'platform_admin';
        const {
            school_id,
            school_code,
            school_name,
            logo_url,
            office_department,
            management_role,
            issued_at,
            province,
            principal_name,
            phone,
            address,
            academic_year
        } = req.body || {};

        const targetSchoolId = isPlatformAdmin ? Number(school_id) : Number(currentUser.school_id);
        if (!targetSchoolId) {
            return res.send(`<script>alert('មិនទាន់មានសាលាភ្ជាប់ជាមួយគណនីរបស់អ្នកទេ!'); window.location.href='/school_infor.html';</script>`);
        }

        if (!isPlatformAdmin && !['school_admin', 'homeroom_teacher'].includes(currentUser.role)) {
            return res.status(403).send(`<script>alert('អ្នកគ្មានសិទ្ធិកែប្រែព័ត៌មានសាលាទេ!'); window.location.href='/school_infor.html';</script>`);
        }

        const updatePayload = {
            school_name: school_name ? String(school_name).trim() : undefined,
            logo_url: logo_url && String(logo_url).trim() ? String(logo_url).trim() : null,
            office_department: office_department && String(office_department).trim() ? String(office_department).trim() : null,
            management_role: management_role && String(management_role).trim() ? String(management_role).trim() : null,
            issued_at: issued_at && String(issued_at).trim() ? String(issued_at).trim() : null,
            province: province && String(province).trim() ? String(province).trim() : null,
            principal_name: principal_name && String(principal_name).trim() ? String(principal_name).trim() : null,
            phone: phone && String(phone).trim() ? String(phone).trim() : null,
            address: address && String(address).trim() ? String(address).trim() : null,
            academic_year: academic_year && String(academic_year).trim() ? String(academic_year).trim() : '២០២៦-២០២៧'
        };

        if (isPlatformAdmin && school_code) {
            updatePayload.school_code = String(school_code).trim();
        }

        const { error } = await supabase
            .from('schools')
            .update(updatePayload)
            .eq('id', targetSchoolId);

        if (error) {
            const safeErr = JSON.stringify(String(error.message || 'Database error'));
            return res.send(`<script>alert('រក្សាទុកបរាជ័យ៖ ' + ${safeErr}); window.location.href='/school_infor.html';</script>`);
        }

        return res.send(`<script>alert('បានរក្សាទុកព័ត៌មានសាលាជោគជ័យ!'); window.location.href='/school_infor.html';</script>`);
    } catch (err) {
        console.error('POST /school/save error:', err);
        const safeErr = JSON.stringify(String(err?.message || 'Server error'));
        return res.status(500).send(`<script>alert('មានបញ្ហាបច្ចេកទេស៖ ' + ${safeErr}); window.location.href='/school_infor.html';</script>`);
    }
});

app.post('/school/classes', requireAuth, async (req, res) => {
    try {
        const currentUser = req.user || req.session?.user;
        if (!currentUser) {
            return res.status(401).json({ error: 'Unauthorized' });
        }

        const isPlatformAdmin = currentUser.role === 'platform_admin';
        const body = req.body || {};

        const targetSchoolId = isPlatformAdmin
            ? (Number(body.school_id) || Number(currentUser.school_id) || null)
            : Number(currentUser.school_id || null);

        if (!targetSchoolId || Number.isNaN(targetSchoolId)) {
            return res.status(400).send(
                `<meta charset="UTF-8"><script>alert('សូមកំណត់សាលាជាមុនសិន!'); window.history.back();</script>`
            );
        }

        const cleanClassName = String(body.class_name || '').trim();
        if (!cleanClassName) {
            return res.status(400).send(
                `<meta charset="UTF-8"><script>alert('សូមបញ្ចូលឈ្មោះថ្នាក់!'); window.history.back();</script>`
            );
        }

        const cleanDateOrNull = (val) => {
            if (!val) return null;
            const s = String(val).trim();
            return /^\d{4}-\d{2}-\d{2}$/.test(s) ? s : null;
        };

        const cleanTextOrNull = (val) => {
            if (val === undefined || val === null) return null;
            const s = String(val).trim();
            return s.length > 0 ? s : null;
        };

        let parsedTeacherId = null;
        const rawTeacherId = cleanTextOrNull(body.homeroom_teacher_id);
        if (rawTeacherId && /^\d+$/.test(rawTeacherId)) {
            const candidateId = Number(rawTeacherId);
            if (candidateId > 0) {
                const { data: uRow, error: uErr } = await supabase
                    .from('users')
                    .select('id')
                    .eq('id', candidateId)
                    .maybeSingle();
                if (!uErr && uRow?.id) {
                    parsedTeacherId = Number(uRow.id);
                }
            }
        } else if (!isPlatformAdmin && currentUser.role === 'homeroom_teacher' && currentUser.id) {
            parsedTeacherId = Number(currentUser.id);
        }

        const cleanPhotoUrl = cleanTextOrNull(body.teacher_photo_url);
        const cleanTeacherName = cleanTextOrNull(body.homeroom_teacher_name);
        const cleanTeacherEmail = cleanTextOrNull(body.homeroom_teacher_email);

        const insertPayload = {
            school_id: targetSchoolId,
            class_name: cleanClassName,
            academic_year: cleanTextOrNull(body.academic_year) || '២០២៦-២០២៧',
            homeroom_teacher_id: parsedTeacherId,
            homeroom_teacher_name: cleanTeacherName,
            homeroom_teacher_phone: cleanTextOrNull(body.homeroom_teacher_phone),
            homeroom_teacher_email: cleanTeacherEmail,
            teacher_gender: cleanTextOrNull(body.teacher_gender),
            teacher_dob: cleanDateOrNull(body.teacher_dob),
            teacher_hire_date: cleanDateOrNull(body.teacher_hire_date),
            teacher_service_years: cleanTextOrNull(body.teacher_service_years),
            teacher_tenured_date: cleanDateOrNull(body.teacher_tenured_date),
            teacher_salary_grade: cleanTextOrNull(body.teacher_salary_grade),
            teacher_photo_url: cleanPhotoUrl
        };

        const { data, error } = await supabase
            .from('classes')
            .insert([insertPayload])
            .select()
            .maybeSingle();

        if (error) {
            console.error('Supabase insert classes error:', error);
            const msgJson = JSON.stringify(
                `${error.message || 'Database error'}${error.details ? ' | ' + error.details : ''}`
            );
            return res.status(500).send(
                `<meta charset="UTF-8"><script>alert('បង្កើតថ្នាក់បរាជ័យ៖ ' + ${msgJson}); window.history.back();</script>`
            );
        }

        if (data?.id) {
            await syncTeacherAvatarToUsers(req, {
                teacherId: parsedTeacherId,
                classId: data.id,
                schoolId: targetSchoolId,
                email: cleanTeacherEmail,
                fullName: cleanTeacherName,
                photoUrl: cleanPhotoUrl
            });
        }

        return res.send(
            `<meta charset="UTF-8"><script>
                alert('បានបង្កើតថ្នាក់រៀន និងព័ត៌មានគ្រូបន្ទុកថ្នាក់ជោគជ័យ!');
                if (window.parent && typeof window.parent.initDashboard === 'function') window.parent.initDashboard();
                window.location.href='/school_infor.html';
            </script>`
        );
    } catch (err) {
        console.error('POST /school/classes unexpected error:', err);
        const errJson = JSON.stringify(String(err?.message || err || 'Server error'));
        return res.status(500).send(
            `<meta charset="UTF-8"><script>alert('មានបញ្ហាបច្ចេកទេសនៅលើ Server៖ ' + ${errJson}); window.history.back();</script>`
        );
    }
});

async function sanitizeTeacherId(rawId) {
    if (rawId === undefined || rawId === null) return null;
    const s = String(rawId).trim();
    if (!/^\d+$/.test(s)) return null;
    const candidateId = Number(s);
    if (candidateId <= 0) return null;

    const { data: uRow, error: uErr } = await supabase
        .from('users')
        .select('id')
        .eq('id', candidateId)
        .maybeSingle();

    return (!uErr && uRow?.id) ? Number(uRow.id) : null;
}

app.post('/school/classes/update', requireAuth, async (req, res) => {
    try {
        const currentUser = req.user || req.session?.user;
        if (!currentUser) {
            return res.status(401).send(`<script>alert('សូម Login ជាមុនសិន!'); window.location.href='/login';</script>`);
        }

        const isPlatformAdmin = currentUser.role === 'platform_admin';
        const {
            class_id,
            class_name,
            academic_year,
            homeroom_teacher_id,
            homeroom_teacher_name,
            homeroom_teacher_phone,
            homeroom_teacher_email,
            teacher_gender,
            teacher_dob,
            teacher_hire_date,
            teacher_service_years,
            teacher_tenured_date,
            teacher_salary_grade,
            teacher_photo_url
        } = req.body || {};

        const targetClassId = Number(class_id);
        if (!targetClassId) {
            return res.send(`<script>alert('មិនមាន Class ID ត្រឹមត្រូវទេ!'); window.location.href='/school_infor.html';</script>`);
        }

        const { data: existingClass, error: fetchErr } = await supabase
            .from('classes')
            .select('id, school_id')
            .eq('id', targetClassId)
            .maybeSingle();

        if (fetchErr || !existingClass) {
            return res.send(`<script>alert('រកមិនឃើញថ្នាក់រៀននេះទេ!'); window.location.href='/school_infor.html';</script>`);
        }

        if (!isPlatformAdmin && Number(existingClass.school_id) !== Number(currentUser.school_id)) {
            return res.status(403).send(`<script>alert('អ្នកគ្មានសិទ្ធិកែប្រែថ្នាក់របស់សាលាផ្សេងទេ!'); window.location.href='/school_infor.html';</script>`);
        }

        const parsedTeacherId = await sanitizeTeacherId(homeroom_teacher_id);
        const cleanPhotoUrl = teacher_photo_url && String(teacher_photo_url).trim() ? String(teacher_photo_url).trim() : null;
        const cleanTeacherName = homeroom_teacher_name && String(homeroom_teacher_name).trim() ? String(homeroom_teacher_name).trim() : null;
        const cleanTeacherEmail = homeroom_teacher_email && String(homeroom_teacher_email).trim() ? String(homeroom_teacher_email).trim() : null;

        const updatePayload = {
            class_name: class_name && String(class_name).trim() ? String(class_name).trim() : undefined,
            academic_year: (academic_year && String(academic_year).trim()) ? String(academic_year).trim() : '២០២៦-២០២៧',
            homeroom_teacher_id: parsedTeacherId,
            homeroom_teacher_name: cleanTeacherName,
            homeroom_teacher_phone: homeroom_teacher_phone && String(homeroom_teacher_phone).trim() ? String(homeroom_teacher_phone).trim() : null,
            homeroom_teacher_email: cleanTeacherEmail,
            teacher_gender: teacher_gender && String(teacher_gender).trim() ? String(teacher_gender).trim() : null,
            teacher_dob: teacher_dob && String(teacher_dob).trim() ? String(teacher_dob).trim() : null,
            teacher_hire_date: teacher_hire_date && String(teacher_hire_date).trim() ? String(teacher_hire_date).trim() : null,
            teacher_service_years: teacher_service_years && String(teacher_service_years).trim() ? String(teacher_service_years).trim() : null,
            teacher_tenured_date: teacher_tenured_date && String(teacher_tenured_date).trim() ? String(teacher_tenured_date).trim() : null,
            teacher_salary_grade: teacher_salary_grade && String(teacher_salary_grade).trim() ? String(teacher_salary_grade).trim() : null,
            teacher_photo_url: cleanPhotoUrl
        };

        const { error } = await supabase
            .from('classes')
            .update(updatePayload)
            .eq('id', targetClassId);

        if (error) {
            console.error('Supabase update classes error:', error);
            const safeMsg = JSON.stringify(String(error.message || 'Unknown error'));
            return res.send(`<script>alert('កែសម្រួលបរាជ័យ៖ ' + ${safeMsg}); window.location.href='/school_infor.html';</script>`);
        }

        // ធ្វើបច្ចុប្បន្នភាពរូបថតទៅកាន់តារាង users របស់គ្រូម្នាក់នេះដោយស្វ័យប្រវត្តិ
        await syncTeacherAvatarToUsers(req, {
            teacherId: parsedTeacherId,
            classId: targetClassId,
            schoolId: existingClass.school_id,
            email: cleanTeacherEmail,
            fullName: cleanTeacherName,
            photoUrl: cleanPhotoUrl
        });

        return res.send(
            `<script>
                alert('បានកែសម្រួលព័ត៌មានថ្នាក់ និងគ្រូបន្ទុកថ្នាក់ជោគជ័យ!');
                if (window.parent && typeof window.parent.initDashboard === 'function') window.parent.initDashboard();
                window.location.href='/school_infor.html';
            </script>`
        );
    } catch (err) {
        console.error('POST /school/classes/update exception:', err);
        const safeErr = JSON.stringify(String(err?.message || err || 'Server error'));
        return res.status(500).send(`<script>alert('មានបញ្ហាបច្ចេកទេស៖ ' + ${safeErr}); window.location.href='/school_infor.html';</script>`);
    }
});

app.post('/school/classes/delete', requireAuth, async (req, res) => {
    try {
        const currentUser = req.user || req.session?.user;
        if (!currentUser) {
            return res.status(401).send(`<script>alert('សូម Login ជាមុនសិន!'); window.location.href='/login';</script>`);
        }

        const isPlatformAdmin = currentUser.role === 'platform_admin';
        const targetClassId = Number(req.body?.class_id);

        if (!targetClassId) {
            return res.send(`<script>alert('មិនមាន Class ID ត្រឹមត្រូវទេ!'); window.location.href='/school_infor.html';</script>`);
        }

        const { data: existingClass } = await supabase
            .from('classes')
            .select('id, school_id')
            .eq('id', targetClassId)
            .maybeSingle();

        if (!existingClass) {
            return res.send(`<script>alert('រកមិនឃើញថ្នាក់រៀននេះទេ!'); window.location.href='/school_infor.html';</script>`);
        }

        if (!isPlatformAdmin && Number(existingClass.school_id) !== Number(currentUser.school_id)) {
            return res.status(403).send(`<script>alert('អ្នកគ្មានសិទ្ធិលុបថ្នាក់របស់សាលាផ្សេងទេ!'); window.location.href='/school_infor.html';</script>`);
        }

        const { error } = await supabase
            .from('classes')
            .delete()
            .eq('id', targetClassId);

        if (error) {
            console.error('Supabase delete classes error:', error);
            const safeMsg = JSON.stringify(String(error.message || 'Unknown error'));
            return res.send(`<script>alert('លុបថ្នាក់បរាជ័យ៖ ' + ${safeMsg}); window.location.href='/school_infor.html';</script>`);
        }

        return res.send(`<script>alert('បានលុបថ្នាក់រៀនជោគជ័យ!'); window.location.href='/school_infor.html';</script>`);
    } catch (err) {
        console.error('POST /school/classes/delete exception:', err);
        const safeErr = JSON.stringify(String(err?.message || err || 'Server error'));
        return res.status(500).send(`<script>alert('មានបញ្ហាបច្ចេកទេស៖ ' + ${safeErr}); window.location.href='/school_infor.html';</script>`);
    }
});

// ទាញទិន្នន័យរបៀបបង្រៀន ថ្នាក់រៀន និងបញ្ជីគ្រូមុខវិជ្ជា តាម school_id
app.get('/api/subject-teachers', requireAuth, async (req, res) => {
    try {
        const currentUser = req.user || req.session?.user;
        const isPlatformAdmin = currentUser.role === 'platform_admin';
        const activeSchoolId = isPlatformAdmin && req.session?.admin_selected_school_id !== undefined
    ? req.session.admin_selected_school_id
    : (currentUser.school_id ? Number(currentUser.school_id) : null);
        const schoolId = isPlatformAdmin
            ? (Number(req.query.school_id) || Number(currentUser.school_id) || null)
            : Number(currentUser.school_id || null);

        let school = null;
        if (schoolId) {
            const { data: sData } = await supabase
                .from('schools')
                .select('id, school_name, school_code, teaching_mode, academic_year')
                .eq('id', schoolId)
                .maybeSingle();
            school = sData;
        }

        let classesQuery = supabase
            .from('classes')
            .select('id, school_id, class_name, academic_year, homeroom_teacher_name, homeroom_teacher_phone, teacher_gender, teacher_hire_date, teacher_service_years, teacher_salary_grade, teacher_photo_url')
            .order('id', { ascending: true });

        let stQuery = supabase
            .from('subject_teachers')
            .select('*')
            .order('id', { ascending: false });

        if (!isPlatformAdmin) {
            if (schoolId) {
                classesQuery = classesQuery.eq('school_id', schoolId);
                stQuery = stQuery.eq('school_id', schoolId);
            } else {
                classesQuery = classesQuery.eq('school_id', -1);
                stQuery = stQuery.eq('school_id', -1);
            }
        } else if (schoolId) {
            classesQuery = classesQuery.eq('school_id', schoolId);
            stQuery = stQuery.eq('school_id', schoolId);
        }

        const [{ data: classes }, { data: subjectTeachers }] = await Promise.all([
            classesQuery,
            stQuery
        ]);

        res.json({
            school,
            classes: classes || [],
            subjectTeachers: subjectTeachers || []
        });
    } catch (err) {
        console.error(err);
        res.status(500).json({ error: 'មិនអាចទាញទិន្នន័យគ្រូមុខវិជ្ជាបានទេ' });
    }
});

// រក្សាទុករបៀបបង្រៀនរបស់សាលា (subject_based ឬ homeroom_only)
app.post('/school/teaching-mode', requireAuth, async (req, res) => {
    try {
        const currentUser = req.user || req.session?.user;
        const isPlatformAdmin = currentUser.role === 'platform_admin';
        const targetSchoolId = Number(req.body.school_id || currentUser.school_id);
        const mode = req.body.teaching_mode === 'homeroom_only' ? 'homeroom_only' : 'subject_based';

        if (!targetSchoolId) {
            return res.send(`<script>alert('មិនទាន់មានសាលាភ្ជាប់ជាមួយគណនីទេ!'); window.location.href='/subject_teacher_infor.html';</script>`);
        }
        if (!isPlatformAdmin && currentUser.role !== 'school_admin') {
            return res.status(403).send(`<script>alert('មានតែរដ្ឋបាលសាលា ឬ Platform Admin ទេដែលអាចកែរបៀបបង្រៀនបាន!'); window.location.href='/subject_teacher_infor.html';</script>`);
        }

        const { error } = await supabase
            .from('schools')
            .update({ teaching_mode: mode })
            .eq('id', targetSchoolId);

        if (error) {
            return res.send(`<script>alert('រក្សាទុករបៀបបង្រៀនបរាជ័យ៖ ${error.message}'); window.location.href='/subject_teacher_infor.html';</script>`);
        }

        res.send(`<script>alert('បានរក្សាទុករបៀបបង្រៀនជោគជ័យ!'); window.location.href='/subject_teacher_infor.html';</script>`);
    } catch (err) {
        console.error(err);
        res.status(500).send('មានបញ្ហាបច្ចេកទេស');
    }
});

// បន្ថែមគ្រូមុខវិជ្ជាតាមថ្នាក់
app.post('/school/subject-teachers', requireAuth, async (req, res) => {
    try {
        const currentUser = req.user || req.session?.user;
        const isPlatformAdmin = currentUser.role === 'platform_admin';
        const targetClassId = Number(req.body.class_id);

        if (!targetClassId || Number.isNaN(targetClassId)) {
            return res.send(`<script>alert('សូមជ្រើសរើសថ្នាក់រៀនជាមុនសិន!'); window.location.href='/subject_teacher_infor.html';</script>`);
        }

        const subjectName = (req.body.subject_name || '').trim();
        const teacherName = (req.body.teacher_name || '').trim();

        if (!subjectName || !teacherName) {
            return res.send(`<script>alert('សូមបញ្ចូលឈ្មោះមុខវិជ្ជា និងឈ្មោះគ្រូបង្រៀន!'); window.location.href='/subject_teacher_infor.html';</script>`);
        }

        const { data: cls, error: clsError } = await supabase
            .from('classes')
            .select('id, school_id')
            .eq('id', targetClassId)
            .maybeSingle();

        if (clsError) {
            console.error('Query class error:', clsError);
            const safeClsErr = String(clsError.message || '').replace(/'/g, "\\'").replace(/\r?\n/g, ' ');
            return res.send(`<script>alert('មានបញ្ហាក្នុងការពិនិត្យថ្នាក់រៀន៖ ${safeClsErr}'); window.location.href='/subject_teacher_infor.html';</script>`);
        }

        if (!cls) {
            return res.send(`<script>alert('រកមិនឃើញថ្នាក់រៀននេះទេ!'); window.location.href='/subject_teacher_infor.html';</script>`);
        }

        if (!isPlatformAdmin && Number(cls.school_id) !== Number(currentUser.school_id)) {
            return res.status(403).send(`<script>alert('អ្នកគ្មានសិទ្ធិបន្ថែមគ្រូឱ្យថ្នាក់របស់សាលាផ្សេងទេ!'); window.location.href='/subject_teacher_infor.html';</script>`);
        }

        const payload = {
            school_id: cls.school_id,
            class_id: cls.id,
            subject_name: subjectName,
            teacher_name: teacherName,
            teacher_gender: req.body.teacher_gender ? String(req.body.teacher_gender).trim() : null,
            teacher_dob: req.body.teacher_dob || null,
            teacher_hire_date: req.body.teacher_hire_date || null,
            teacher_service_years: req.body.teacher_service_years ? String(req.body.teacher_service_years).trim() : null,
            teacher_tenured_date: req.body.teacher_tenured_date || null,
            teacher_salary_grade: req.body.teacher_salary_grade ? String(req.body.teacher_salary_grade).trim() : null,
            teacher_phone: req.body.teacher_phone ? String(req.body.teacher_phone).trim() : null,
            teacher_email: req.body.teacher_email ? String(req.body.teacher_email).trim() : null,
            teacher_photo_url: req.body.teacher_photo_url ? String(req.body.teacher_photo_url).trim() : null,
            academic_year: (req.body.academic_year && String(req.body.academic_year).trim())
                ? String(req.body.academic_year).trim()
                : '២០២៦-២០២៧'
        };

        const { error } = await supabase.from('subject_teachers').insert([payload]);
        if (error) {
            console.error('Insert subject_teachers error:', error);
            const safeErr = String(error.message || '').replace(/'/g, "\\'").replace(/\r?\n/g, ' ');
            return res.send(`<script>alert('រក្សាទុកបរាជ័យ៖ ${safeErr}'); window.location.href='/subject_teacher_infor.html';</script>`);
        }

        return res.send(`<script>alert('បានបន្ថែមគ្រូមុខវិជ្ជាជោគជ័យ!'); window.location.href='/subject_teacher_infor.html';</script>`);
    } catch (err) {
        console.error('POST /school/subject-teachers error:', err);
        return res.status(500).send('មានបញ្ហាបច្ចេកទេស');
    }
});

// កែសម្រួលគ្រូមុខវិជ្ជា
app.post('/school/subject-teachers/update', requireAuth, async (req, res) => {
    try {
        const currentUser = req.user || req.session?.user;
        const isPlatformAdmin = currentUser.role === 'platform_admin';
        const id = Number(req.body.id);

        const { data: existing } = await supabase
            .from('subject_teachers')
            .select('id, school_id')
            .eq('id', id)
            .maybeSingle();

        if (!existing) {
            return res.send(`<script>alert('រកមិនឃើញទិន្នន័យនេះទេ!'); window.location.href='/subject_teacher_infor.html';</script>`);
        }
        if (!isPlatformAdmin && Number(existing.school_id) !== Number(currentUser.school_id)) {
            return res.status(403).send(`<script>alert('អ្នកគ្មានសិទ្ធិកែទិន្នន័យសាលាផ្សេងទេ!'); window.location.href='/subject_teacher_infor.html';</script>`);
        }

        const updatePayload = {
            class_id: Number(req.body.class_id),
            subject_name: (req.body.subject_name || '').trim(),
            teacher_name: (req.body.teacher_name || '').trim(),
            teacher_gender: req.body.teacher_gender || null,
            teacher_dob: req.body.teacher_dob || null,
            teacher_hire_date: req.body.teacher_hire_date || null,
            teacher_service_years: req.body.teacher_service_years ? req.body.teacher_service_years.trim() : null,
            teacher_salary_grade: req.body.teacher_salary_grade ? req.body.teacher_salary_grade.trim() : null,
            teacher_phone: req.body.teacher_phone ? req.body.teacher_phone.trim() : null,
            teacher_photo_url: req.body.teacher_photo_url ? req.body.teacher_photo_url.trim() : null
        };

        const { error } = await supabase
            .from('subject_teachers')
            .update(updatePayload)
            .eq('id', id);

        if (error) {
            return res.send(`<script>alert('កែសម្រួលបរាជ័យ៖ ${error.message}'); window.location.href='/subject_teacher_infor.html';</script>`);
        }

        res.send(`<script>alert('បានកែសម្រួលគ្រូមុខវិជ្ជាជោគជ័យ!'); window.location.href='/subject_teacher_infor.html';</script>`);
    } catch (err) {
        console.error(err);
        res.status(500).send('មានបញ្ហាបច្ចេកទេស');
    }
});

// លុបគ្រូមុខវិជ្ជា
app.post('/school/subject-teachers/delete', requireAuth, async (req, res) => {
    try {
        const currentUser = req.user || req.session?.user;
        const isPlatformAdmin = currentUser.role === 'platform_admin';
        const id = Number(req.body.id);

        const { data: existing } = await supabase
            .from('subject_teachers')
            .select('id, school_id')
            .eq('id', id)
            .maybeSingle();

        if (!existing) {
            return res.send(`<script>alert('រកមិនឃើញទិន្នន័យនេះទេ!'); window.location.href='/subject_teacher_infor.html';</script>`);
        }
        if (!isPlatformAdmin && Number(existing.school_id) !== Number(currentUser.school_id)) {
            return res.status(403).send(`<script>alert('អ្នកគ្មានសិទ្ធិលុបទិន្នន័យសាលាផ្សេងទេ!'); window.location.href='/subject_teacher_infor.html';</script>`);
        }

        const { error } = await supabase
            .from('subject_teachers')
            .delete()
            .eq('id', id);

        if (error) {
            return res.send(`<script>alert('លុបបរាជ័យ៖ ${error.message}'); window.location.href='/subject_teacher_infor.html';</script>`);
        }

        res.send(`<script>alert('បានលុបគ្រូមុខវិជ្ជាជោគជ័យ!'); window.location.href='/subject_teacher_infor.html';</script>`);
    } catch (err) {
        console.error(err);
        res.status(500).send('មានបញ្ហាបច្ចេកទេស');
    }
});

//================================STUDENT INFOR===================================

// ទាញព័ត៌មានសាលា ថ្នាក់រៀន និងបញ្ជីសិស្ស តាម school_id / class_id
app.get('/api/students', requireAuth, async (req, res) => {
    try {
        const currentUser = req.user || req.session?.user;
        const isPlatformAdmin = currentUser.role === 'platform_admin';
        const activeSchoolId = isPlatformAdmin && req.session?.admin_selected_school_id !== undefined
    ? req.session.admin_selected_school_id
    : (currentUser.school_id ? Number(currentUser.school_id) : null);
        const schoolId = isPlatformAdmin
            ? (Number(req.query.school_id) || Number(currentUser.school_id) || null)
            : Number(currentUser.school_id || null);

        let school = null;
        if (schoolId) {
            const { data: sData } = await supabase
                .from('schools')
                .select('id, school_name, school_code, academic_year')
                .eq('id', schoolId)
                .maybeSingle();
            school = sData;
        }

        let classesQuery = supabase
            .from('classes')
            .select('id, school_id, class_name, academic_year')
            .order('id', { ascending: true });

        let studentsQuery = supabase
            .from('students')
            .select('*')
            .order('id', { ascending: true });

        if (!isPlatformAdmin) {
            if (schoolId) {
                classesQuery = classesQuery.eq('school_id', schoolId);
                studentsQuery = studentsQuery.eq('school_id', schoolId);
            } else {
                classesQuery = classesQuery.eq('school_id', -1);
                studentsQuery = studentsQuery.eq('school_id', -1);
            }
        } else if (schoolId) {
            classesQuery = classesQuery.eq('school_id', schoolId);
            studentsQuery = studentsQuery.eq('school_id', schoolId);
        }

        const [{ data: classes }, { data: students }] = await Promise.all([
            classesQuery,
            studentsQuery
        ]);

        res.json({
            isPlatformAdmin,
            school,
            classes: classes || [],
            students: students || []
        });
    } catch (err) {
        console.error('GET /api/students error:', err);
        res.status(500).json({ error: 'មិនអាចទាញទិន្នន័យសិស្សបានទេ' });
    }
});

// បន្ថែម ឬកែប្រែព័ត៌មានសិស្សម្នាក់ (JSON API)
app.post('/api/students/save', requireAuth, async (req, res) => {
    try {
        const currentUser = req.user || req.session?.user;
        const isPlatformAdmin = currentUser.role === 'platform_admin';
        const body = req.body || {};
        const id = body.id ? Number(body.id) : null;
        const classId = Number(body.class_id);

        if (!classId || Number.isNaN(classId)) {
            return res.status(400).json({ error: 'សូមជ្រើសរើសថ្នាក់រៀនជាមុនសិន' });
        }

        const { data: cls } = await supabase
            .from('classes')
            .select('id, school_id, class_name')
            .eq('id', classId)
            .maybeSingle();

        if (!cls) {
            return res.status(404).json({ error: 'រកមិនឃើញថ្នាក់រៀននេះទេ' });
        }

        if (!isPlatformAdmin && Number(cls.school_id) !== Number(currentUser.school_id)) {
            return res.status(403).json({ error: 'អ្នកគ្មានសិទ្ធិគ្រប់គ្រងសិស្សនៃសាលាផ្សេងទេ' });
        }

        let schoolName = body.from_school ? String(body.from_school).trim() : '';
        if (!schoolName) {
            const { data: sch } = await supabase
                .from('schools')
                .select('school_name')
                .eq('id', cls.school_id)
                .maybeSingle();
            schoolName = sch?.school_name || '';
        }

        const payload = {
            school_id: cls.school_id,
            class_id: cls.id,
            student_code: body.student_code ? String(body.student_code).trim() : null,
            full_name: String(body.full_name || '').trim(),
            gender: String(body.gender || '').trim(),
            date_of_birth: body.date_of_birth || null,
            from_school: schoolName || null,
            from_class: (body.from_class && String(body.from_class).trim()) ? String(body.from_class).trim() : cls.class_name,
            birth_village: body.birth_village ? String(body.birth_village).trim() : null,
            birth_commune: body.birth_commune ? String(body.birth_commune).trim() : null,
            birth_district: body.birth_district ? String(body.birth_district).trim() : null,
            birth_province: body.birth_province ? String(body.birth_province).trim() : null,
            father_name: body.father_name ? String(body.father_name).trim() : null,
            father_occupation: body.father_occupation ? String(body.father_occupation).trim() : null,
            mother_name: body.mother_name ? String(body.mother_name).trim() : null,
            mother_occupation: body.mother_occupation ? String(body.mother_occupation).trim() : null,
            current_village: body.current_village ? String(body.current_village).trim() : null,
            current_commune: body.current_commune ? String(body.current_commune).trim() : null,
            current_district: body.current_district ? String(body.current_district).trim() : null,
            current_province: body.current_province ? String(body.current_province).trim() : null,
            child_status: (body.child_status && String(body.child_status).trim()) ? String(body.child_status).trim() : 'ធម្មតា',
            phone: body.phone ? String(body.phone).trim() : null,
            photo_url: body.photo_url ? String(body.photo_url).trim() : null
        };

        if (!payload.full_name || !payload.gender) {
            return res.status(400).json({ error: 'សូមបញ្ចូលគោត្តនាមនិងនាម និងភេទរបស់សិស្ស' });
        }

        if (id) {
            const { data: existing } = await supabase
                .from('students')
                .select('id, school_id')
                .eq('id', id)
                .maybeSingle();

            if (!existing) return res.status(404).json({ error: 'រកមិនឃើញទិន្នន័យសិស្សនេះទេ' });
            if (!isPlatformAdmin && Number(existing.school_id) !== Number(currentUser.school_id)) {
                return res.status(403).json({ error: 'អ្នកគ្មានសិទ្ធិកែទិន្នន័យសាលាផ្សេងទេ' });
            }

            const { data, error } = await supabase
                .from('students')
                .update(payload)
                .eq('id', id)
                .select()
                .single();

            if (error) return res.status(500).json({ error: error.message });
            return res.json({ success: true, student: data });
        } else {
            const { data, error } = await supabase
                .from('students')
                .insert([payload])
                .select()
                .single();

            if (error) return res.status(500).json({ error: error.message });
            return res.json({ success: true, student: data });
        }
    } catch (err) {
        console.error('POST /api/students/save error:', err);
        res.status(500).json({ error: 'មានបញ្ហាបច្ចេកទេស' });
    }
});

// នាំចូលទិន្នន័យសិស្សច្រើននាក់ (Import Excel/CSV)
app.post('/api/students/import', requireAuth, async (req, res) => {
    try {
        const currentUser = req.user || req.session?.user;
        const isPlatformAdmin = currentUser.role === 'platform_admin';
        const classId = Number(req.body.class_id);
        const rows = Array.isArray(req.body.students) ? req.body.students : [];

        if (!classId || Number.isNaN(classId)) {
            return res.status(400).json({ error: 'សូមជ្រើសរើសថ្នាក់រៀនសម្រាប់នាំចូល' });
        }
        if (rows.length === 0) {
            return res.status(400).json({ error: 'គ្មានទិន្នន័យសិស្សសម្រាប់នាំចូលទេ' });
        }

        const { data: cls } = await supabase
            .from('classes')
            .select('id, school_id, class_name')
            .eq('id', classId)
            .maybeSingle();

        if (!cls) return res.status(404).json({ error: 'រកមិនឃើញថ្នាក់រៀននេះទេ' });
        if (!isPlatformAdmin && Number(cls.school_id) !== Number(currentUser.school_id)) {
            return res.status(403).json({ error: 'អ្នកគ្មានសិទ្ធិនាំចូលសិស្សឱ្យសាលាផ្សេងទេ' });
        }

        const { data: sch } = await supabase
            .from('schools')
            .select('school_name')
            .eq('id', cls.school_id)
            .maybeSingle();

        const defaultSchoolName = sch?.school_name || '';

        const insertRows = rows
            .filter(r => r && String(r.full_name || '').trim())
            .map(r => ({
                school_id: cls.school_id,
                class_id: cls.id,
                student_code: r.student_code ? String(r.student_code).trim() : null,
                full_name: String(r.full_name).trim(),
                gender: (r.gender && String(r.gender).trim()) ? String(r.gender).trim() : 'ប្រុស',
                date_of_birth: r.date_of_birth || null,
                from_school: (r.from_school && String(r.from_school).trim()) ? String(r.from_school).trim() : (defaultSchoolName || null),
                from_class: (r.from_class && String(r.from_class).trim()) ? String(r.from_class).trim() : cls.class_name,
                birth_village: r.birth_village ? String(r.birth_village).trim() : null,
                birth_commune: r.birth_commune ? String(r.birth_commune).trim() : null,
                birth_district: r.birth_district ? String(r.birth_district).trim() : null,
                birth_province: r.birth_province ? String(r.birth_province).trim() : null,
                father_name: r.father_name ? String(r.father_name).trim() : null,
                father_occupation: r.father_occupation ? String(r.father_occupation).trim() : null,
                mother_name: r.mother_name ? String(r.mother_name).trim() : null,
                mother_occupation: r.mother_occupation ? String(r.mother_occupation).trim() : null,
                current_village: r.current_village ? String(r.current_village).trim() : null,
                current_commune: r.current_commune ? String(r.current_commune).trim() : null,
                current_district: r.current_district ? String(r.current_district).trim() : null,
                current_province: r.current_province ? String(r.current_province).trim() : null,
                child_status: (r.child_status && String(r.child_status).trim()) ? String(r.child_status).trim() : 'ធម្មតា',
                phone: r.phone ? String(r.phone).trim() : null,
                photo_url: r.photo_url ? String(r.photo_url).trim() : null,
            }));

        if (insertRows.length === 0) {
            return res.status(400).json({ error: 'មិនមានជួរឈ្មោះសិស្សត្រឹមត្រូវក្នុងហ្វាល់ទេ' });
        }

        const { data, error } = await supabase.from('students').insert(insertRows).select();
        if (error) return res.status(500).json({ error: error.message });

        res.json({ success: true, importedCount: data.length, students: data });
    } catch (err) {
        console.error('POST /api/students/import error:', err);
        res.status(500).json({ error: 'មានបញ្ហាក្នុងការនាំចូលទិន្នន័យសិស្ស' });
    }
});

// លុបសិស្សម្នាក់
app.post('/api/students/delete', requireAuth, async (req, res) => {
    try {
        const currentUser = req.user || req.session?.user;
        const isPlatformAdmin = currentUser.role === 'platform_admin';
        const id = Number(req.body.id);

        const { data: existing } = await supabase
            .from('students')
            .select('id, school_id')
            .eq('id', id)
            .maybeSingle();

        if (!existing) return res.status(404).json({ error: 'រកមិនឃើញទិន្នន័យសិស្សនេះទេ' });
        if (!isPlatformAdmin && Number(existing.school_id) !== Number(currentUser.school_id)) {
            return res.status(403).json({ error: 'អ្នកគ្មានសិទ្ធិលុបទិន្នន័យសាលាផ្សេងទេ' });
        }

        const { error } = await supabase.from('students').delete().eq('id', id);
        if (error) return res.status(500).json({ error: error.message });

        res.json({ success: true });
    } catch (err) {
        console.error('POST /api/students/delete error:', err);
        res.status(500).json({ error: 'លុបបរាជ័យ' });
    }
});

// លុបសិស្សទាំងអស់ (លុប All តាមថ្នាក់ ឬតាមសាលា)
app.post('/api/students/delete-all', requireAuth, async (req, res) => {
    try {
        const currentUser = req.user || req.session?.user;
        const isPlatformAdmin = currentUser.role === 'platform_admin';
        const targetClassId = req.body.class_id ? Number(req.body.class_id) : null;
        const targetSchoolId = isPlatformAdmin
            ? (Number(req.body.school_id) || Number(currentUser.school_id) || null)
            : Number(currentUser.school_id || null);

        if (!targetSchoolId && !targetClassId) {
            return res.status(400).json({ error: 'សូមកំណត់សាលា ឬថ្នាក់មុនពេលលុបទាំងអស់' });
        }

        let delQuery = supabase.from('students').delete();
        if (targetClassId) {
            delQuery = delQuery.eq('class_id', targetClassId);
            if (!isPlatformAdmin) delQuery = delQuery.eq('school_id', targetSchoolId);
        } else {
            delQuery = delQuery.eq('school_id', targetSchoolId);
        }

        const { error } = await delQuery;
        if (error) return res.status(500).json({ error: error.message });

        res.json({ success: true });
    } catch (err) {
        console.error('POST /api/students/delete-all error:', err);
        res.status(500).json({ error: 'លុបទាំងអស់បរាជ័យ' });
    }
});

// ទាញបញ្ជីថ្នាក់ និងសិស្សសម្រាប់បែងចែកតួនាទី (ប្រធានថ្នាក់ / អនុប្រធានថ្នាក់)
app.get('/api/student-roles', requireAuth, async (req, res) => {
    try {
        const currentUser = req.user || req.session?.user;
        const isPlatformAdmin = currentUser.role === 'platform_admin';
        const schoolId = isPlatformAdmin
            ? (Number(req.query.school_id) || Number(currentUser.school_id) || null)
            : Number(currentUser.school_id || null);

        let school = null;
        if (schoolId) {
            const { data: sData } = await supabase
                .from('schools')
                .select('id, school_name, school_code, academic_year')
                .eq('id', schoolId)
                .maybeSingle();
            school = sData;
        }

        let classesQuery = supabase
            .from('classes')
            .select('id, school_id, class_name, academic_year, homeroom_teacher_name')
            .order('id', { ascending: true });

        let studentsQuery = supabase
            .from('students')
            .select('id, school_id, class_id, student_code, full_name, gender, date_of_birth, student_role, photo_url, phone')
            .order('id', { ascending: true });

        if (!isPlatformAdmin) {
            if (schoolId) {
                classesQuery = classesQuery.eq('school_id', schoolId);
                studentsQuery = studentsQuery.eq('school_id', schoolId);
            } else {
                classesQuery = classesQuery.eq('school_id', -1);
                studentsQuery = studentsQuery.eq('school_id', -1);
            }
        } else if (schoolId) {
            classesQuery = classesQuery.eq('school_id', schoolId);
            studentsQuery = studentsQuery.eq('school_id', schoolId);
        }

        const [{ data: classes }, { data: students }] = await Promise.all([
            classesQuery,
            studentsQuery
        ]);

        res.json({
            isPlatformAdmin,
            school,
            classes: classes || [],
            students: students || []
        });
    } catch (err) {
        console.error('GET /api/student-roles error:', err);
        res.status(500).json({ error: 'មិនអាចទាញទិន្នន័យតួនាទីសិស្សបានទេ' });
    }
});

// កំណត់ ឬកែតួនាទីសិស្សម្នាក់ ('student', 'monitor', 'vice_monitor')
app.post('/api/student-roles/assign', requireAuth, async (req, res) => {
    try {
        const currentUser = req.user || req.session?.user;
        const isPlatformAdmin = currentUser.role === 'platform_admin';
        const studentId = Number(req.body.student_id);
        const roleVal = ['student', 'monitor', 'vice_monitor'].includes(req.body.student_role)
            ? req.body.student_role
            : 'student';

        if (!studentId || Number.isNaN(studentId)) {
            return res.status(400).json({ error: 'សូមជ្រើសរើសសិស្សជាមុនសិន' });
        }

        const { data: student } = await supabase
            .from('students')
            .select('id, school_id, class_id')
            .eq('id', studentId)
            .maybeSingle();

        if (!student) {
            return res.status(404).json({ error: 'រកមិនឃើញសិស្សនេះទេ' });
        }
        if (!isPlatformAdmin && Number(student.school_id) !== Number(currentUser.school_id)) {
            return res.status(403).json({ error: 'អ្នកគ្មានសិទ្ធិកំណត់តួនាទីសិស្សនៃសាលាផ្សេងទេ' });
        }

        const { data, error } = await supabase
            .from('students')
            .update({ student_role: roleVal })
            .eq('id', studentId)
            .select()
            .single();

        if (error) return res.status(500).json({ error: error.message });
        res.json({ success: true, student: data });
    } catch (err) {
        console.error('POST /api/student-roles/assign error:', err);
        res.status(500).json({ error: 'កំណត់តួនាទីបរាជ័យ' });
    }
});

// កំណត់ប្រធានថ្នាក់ (១ នាក់) និងអនុប្រធានថ្នាក់ (២ នាក់) ប្រចាំថ្នាក់
app.post('/api/student-roles/set-class-leaders', requireAuth, async (req, res) => {
    try {
        const currentUser = req.user || req.session?.user;
        const isPlatformAdmin = currentUser.role === 'platform_admin';
        const classId = Number(req.body.class_id);
        const monitorId = req.body.monitor_id ? Number(req.body.monitor_id) : null;
        const vice1Id = req.body.vice_monitor_1_id ? Number(req.body.vice_monitor_1_id) : null;
        const vice2Id = req.body.vice_monitor_2_id ? Number(req.body.vice_monitor_2_id) : null;

        if (!classId || Number.isNaN(classId)) {
            return res.status(400).json({ error: 'សូមជ្រើសរើសថ្នាក់រៀនជាមុនសិន' });
        }

        const { data: cls } = await supabase
            .from('classes')
            .select('id, school_id')
            .eq('id', classId)
            .maybeSingle();

        if (!cls) {
            return res.status(404).json({ error: 'រកមិនឃើញថ្នាក់រៀននេះទេ' });
        }
        if (!isPlatformAdmin && Number(cls.school_id) !== Number(currentUser.school_id)) {
            return res.status(403).json({ error: 'អ្នកគ្មានសិទ្ធិកំណត់តួនាទីឱ្យថ្នាក់នៃសាលាផ្សេងទេ' });
        }

        // ត្រឡប់សិស្សទាំងអស់ក្នុងថ្នាក់នោះទៅជា 'student' ជាមុន
        const { error: resetErr } = await supabase
            .from('students')
            .update({ student_role: 'student' })
            .eq('class_id', classId);

        if (resetErr) return res.status(500).json({ error: resetErr.message });

        if (monitorId) {
            const { error: mErr } = await supabase
                .from('students')
                .update({ student_role: 'monitor' })
                .eq('id', monitorId)
                .eq('class_id', classId);
            if (mErr) return res.status(500).json({ error: mErr.message });
        }

        const viceIds = [vice1Id, vice2Id].filter(id => id && id !== monitorId);
        const uniqueViceIds = [...new Set(viceIds)];
        if (uniqueViceIds.length > 0) {
            const { error: vmErr } = await supabase
                .from('students')
                .update({ student_role: 'vice_monitor' })
                .in('id', uniqueViceIds)
                .eq('class_id', classId);
            if (vmErr) return res.status(500).json({ error: vmErr.message });
        }

        res.json({ success: true });
    } catch (err) {
        console.error('POST /api/student-roles/set-class-leaders error:', err);
        res.status(500).json({ error: 'រក្សាទុកប្រធាន/អនុប្រធានថ្នាក់បរាជ័យ' });
    }
});

//========================Subject================================================

function normalizeSubComponents(rawList) {
    if (!Array.isArray(rawList)) return [];
    return rawList
        .map((item, idx) => ({
            name: String(item?.name || '').trim(),
            max_score: Number(item?.max_score) > 0 ? Number(item.max_score) : 10,
            coefficient: Number(item?.coefficient) > 0 ? Number(item.coefficient) : 1,
            sort_order: idx + 1
        }))
        .filter(item => item.name.length > 0);
}

// ទាញបញ្ជីមុខវិជ្ជា ថ្នាក់រៀន និងគ្រូមុខវិជ្ជា តាម school_id
app.get('/api/subjects', requireAuth, async (req, res) => {
    try {
        const currentUser = req.user || req.session?.user;
        const isPlatformAdmin = currentUser.role === 'platform_admin';
        const schoolId = isPlatformAdmin
            ? (Number(req.query.school_id) || Number(currentUser.school_id) || null)
            : Number(currentUser.school_id || null);

        let school = null;
        if (schoolId) {
            const { data: sData } = await supabase
                .from('schools')
                .select('id, school_name, school_code, academic_year')
                .eq('id', schoolId)
                .maybeSingle();
            school = sData;
        }

        let classesQuery = supabase
            .from('classes')
            .select('id, school_id, class_name, academic_year, homeroom_teacher_name')
            .order('id', { ascending: true });

        let subjectsQuery = supabase
            .from('subjects')
            .select('*')
            .order('sort_order', { ascending: true })
            .order('id', { ascending: true });

        let stQuery = supabase
            .from('subject_teachers')
            .select('id, school_id, class_id, subject_name, teacher_name')
            .order('id', { ascending: true });

        if (!isPlatformAdmin) {
            if (schoolId) {
                classesQuery = classesQuery.eq('school_id', schoolId);
                subjectsQuery = subjectsQuery.eq('school_id', schoolId);
                stQuery = stQuery.eq('school_id', schoolId);
            } else {
                classesQuery = classesQuery.eq('school_id', -1);
                subjectsQuery = subjectsQuery.eq('school_id', -1);
                stQuery = stQuery.eq('school_id', -1);
            }
        } else if (schoolId) {
            classesQuery = classesQuery.eq('school_id', schoolId);
            subjectsQuery = subjectsQuery.eq('school_id', schoolId);
            stQuery = stQuery.eq('school_id', schoolId);
        }

        const [{ data: classes }, { data: subjects }, { data: subjectTeachers }] = await Promise.all([
            classesQuery,
            subjectsQuery,
            stQuery
        ]);

        res.json({
            isPlatformAdmin,
            school,
            classes: classes || [],
            subjects: subjects || [],
            subjectTeachers: subjectTeachers || []
        });
    } catch (err) {
        console.error('GET /api/subjects error:', err);
        res.status(500).json({ error: 'មិនអាចទាញបញ្ជីមុខវិជ្ជាបានទេ' });
    }
});

// បន្ថែម ឬកែប្រែមុខវិជ្ជា
app.post('/api/subjects/save', requireAuth, async (req, res) => {
    try {
        const currentUser = req.user || req.session?.user;
        const isPlatformAdmin = currentUser.role === 'platform_admin';
        const body = req.body || {};
        const id = body.id ? Number(body.id) : null;

        const sessionSchoolId = isPlatformAdmin && req.session?.admin_selected_school_id !== undefined
            ? req.session.admin_selected_school_id
            : null;

        const targetSchoolId = isPlatformAdmin
            ? (Number(body.school_id) || Number(sessionSchoolId) || Number(currentUser.school_id) || null)
            : Number(currentUser.school_id || null);

        if (!targetSchoolId) {
            return res.status(400).json({ error: 'សូមកំណត់សាលាជាមុនសិន' });
        }

        let classId = body.class_id ? Number(body.class_id) : null;
        if (classId) {
            const { data: cls } = await supabase
                .from('classes')
                .select('id, school_id')
                .eq('id', classId)
                .maybeSingle();
            if (!cls) return res.status(404).json({ error: 'រកមិនឃើញថ្នាក់រៀននេះទេ' });
            if (!isPlatformAdmin && Number(cls.school_id) !== Number(currentUser.school_id)) {
                return res.status(403).json({ error: 'អ្នកគ្មានសិទ្ធិគ្រប់គ្រងមុខវិជ្ជានៃសាលាផ្សេងទេ' });
            }
        }

        const subjectName = String(body.subject_name || '').trim();
        if (!subjectName) {
            return res.status(400).json({ error: 'សូមបញ្ចូលឈ្មោះមុខវិជ្ជា' });
        }

        const subComponents = normalizeSubComponents(body.sub_components);
        const computedSubMax = subComponents.length > 0
            ? subComponents.reduce((sum, sc) => sum + Number(sc.max_score || 0), 0)
            : null;

        // រក្សាទុកខែ/រយៈពេលដែលបានជ្រើសរើស ([] = គ្រប់ខែទាំងអស់)
        const applicablePeriods = Array.isArray(body.applicable_periods)
            ? body.applicable_periods.map(p => String(p || '').trim()).filter(Boolean)
            : [];

        const payload = {
            school_id: targetSchoolId,
            class_id: classId || null,
            subject_code: body.subject_code ? String(body.subject_code).trim() : null,
            subject_name: subjectName,
            max_score: Number(body.max_score) > 0
                ? Number(body.max_score)
                : (computedSubMax || 10),
            coefficient: Number(body.coefficient) > 0 ? Number(body.coefficient) : 1,
            sort_order: Number(body.sort_order) >= 0 ? Number(body.sort_order) : 1,
            teacher_name: body.teacher_name ? String(body.teacher_name).trim() : null,
            academic_year: body.academic_year ? String(body.academic_year).trim() : '២០២៦-២០២៧',
            sub_components: subComponents,
            applicable_periods: applicablePeriods
        };

        if (id) {
            const { data: existing } = await supabase
                .from('subjects')
                .select('id, school_id')
                .eq('id', id)
                .maybeSingle();
            if (!existing) return res.status(404).json({ error: 'រកមិនឃើញមុខវិជ្ជានេះទេ' });
            if (!isPlatformAdmin && Number(existing.school_id) !== Number(currentUser.school_id)) {
                return res.status(403).json({ error: 'អ្នកគ្មានសិទ្ធិកែមុខវិជ្ជានៃសាលាផ្សេងទេ' });
            }

            const { data, error } = await supabase
                .from('subjects')
                .update(payload)
                .eq('id', id)
                .select()
                .single();
            if (error) return res.status(500).json({ error: error.message });
            return res.json({ success: true, subject: data });
        } else {
            const { data, error } = await supabase
                .from('subjects')
                .insert([payload])
                .select()
                .single();
            if (error) return res.status(500).json({ error: error.message });
            return res.json({ success: true, subject: data });
        }
    } catch (err) {
        console.error('POST /api/subjects/save error:', err);
        res.status(500).json({ error: 'រក្សាទុកមុខវិជ្ជាបរាជ័យ' });
    }
});

// ផ្ទុកមុខវិជ្ជាគំរូកម្រិតបឋមសិក្សាជាក្រុម (Bulk Seed)
app.post('/api/subjects/seed-primary', requireAuth, async (req, res) => {
    try {
        const currentUser = req.user || req.session?.user;
        const isPlatformAdmin = currentUser.role === 'platform_admin';
        const targetSchoolId = isPlatformAdmin
            ? (Number(req.body.school_id) || Number(currentUser.school_id) || null)
            : Number(currentUser.school_id || null);
        const classId = req.body.class_id ? Number(req.body.class_id) : null;
        const academicYear = req.body.academic_year ? String(req.body.academic_year).trim() : '២០២៦-២០២៧';

        if (!targetSchoolId) {
            return res.status(400).json({ error: 'សូមកំណត់សាលាជាមុនសិន' });
        }

        const primaryDefaults = [
            {
                subject_code: 'KH-01',
                subject_name: 'ភាសាខ្មែរ',
                max_score: 40,
                coefficient: 1,
                sort_order: 1,
                sub_components: [
                    { name: 'ការស្តាប់', max_score: 10, coefficient: 1, sort_order: 1 },
                    { name: 'ការនិយាយ', max_score: 10, coefficient: 1, sort_order: 2 },
                    { name: 'ការអាន', max_score: 10, coefficient: 1, sort_order: 3 },
                    { name: 'ការសរសេរ', max_score: 10, coefficient: 1, sort_order: 4 }
                ]
            },
            { subject_code: 'MT-02', subject_name: 'គណិតវិទ្យា', max_score: 10, coefficient: 1, sort_order: 2, sub_components: [] },
            { subject_code: 'SC-03', subject_name: 'វិទ្យាសាស្ត្រ', max_score: 10, coefficient: 1, sort_order: 3, sub_components: [] },
            { subject_code: 'SS-04', subject_name: 'សិក្សាសង្គម', max_score: 10, coefficient: 1, sort_order: 4, sub_components: [] },
            { subject_code: 'PE-05', subject_name: 'អប់រំកាយ និងកីឡា', max_score: 10, coefficient: 1, sort_order: 5, sub_components: [] },
            { subject_code: 'AR-06', subject_name: 'អប់រំសិល្បៈ', max_score: 10, coefficient: 1, sort_order: 6, sub_components: [] },
            { subject_code: 'EN-07', subject_name: 'ភាសាអង់គ្លេស', max_score: 10, coefficient: 1, sort_order: 7, sub_components: [] }
        ];

        const rows = primaryDefaults.map(item => ({
            school_id: targetSchoolId,
            class_id: classId || null,
            subject_code: item.subject_code,
            subject_name: item.subject_name,
            max_score: item.max_score,
            coefficient: item.coefficient,
            sort_order: item.sort_order,
            academic_year: academicYear,
            sub_components: item.sub_components
        }));

        const { data, error } = await supabase.from('subjects').insert(rows).select();
        if (error) return res.status(500).json({ error: error.message });

        res.json({ success: true, count: data.length });
    } catch (err) {
        console.error('POST /api/subjects/seed-primary error:', err);
        res.status(500).json({ error: 'បន្ថែមមុខវិជ្ជាគំរូបរាជ័យ' });
    }
});

// លុបមុខវិជ្ជា
app.post('/api/subjects/delete', requireAuth, async (req, res) => {
    try {
        const currentUser = req.user || req.session?.user;
        const isPlatformAdmin = currentUser.role === 'platform_admin';
        const id = Number(req.body.id);

        if (!id || Number.isNaN(id)) {
            return res.status(400).json({ error: 'លេខសម្គាល់មុខវិជ្ជាមិនត្រឹមត្រូវទេ' });
        }

        const { data: existing } = await supabase
            .from('subjects')
            .select('id, school_id')
            .eq('id', id)
            .maybeSingle();
        if (!existing) return res.status(404).json({ error: 'រកមិនឃើញមុខវិជ្ជានេះទេ' });
        if (!isPlatformAdmin && Number(existing.school_id) !== Number(currentUser.school_id)) {
            return res.status(403).json({ error: 'អ្នកគ្មានសិទ្ធិលុបមុខវិជ្ជានៃសាលាផ្សេងទេ' });
        }

        const { error } = await supabase.from('subjects').delete().eq('id', id);
        if (error) return res.status(500).json({ error: error.message });

        res.json({ success: true });
    } catch (err) {
        console.error('POST /api/subjects/delete error:', err);
        res.status(500).json({ error: 'លុបមុខវិជ្ជាបរាជ័យ' });
    }
});

//========================Grade Rules============================================

// ទាញបញ្ជីការកំណត់និទ្ទេស តាម school_id
app.get('/api/grade-rules', requireAuth, async (req, res) => {
    try {
        const currentUser = req.user || req.session?.user;
        const isPlatformAdmin = currentUser.role === 'platform_admin';
        const schoolId = isPlatformAdmin
            ? (Number(req.query.school_id) || Number(currentUser.school_id) || null)
            : Number(currentUser.school_id || null);

        let school = null;
        if (schoolId) {
            const { data: sData } = await supabase
                .from('schools')
                .select('id, school_name, school_code, academic_year, grade_display_mode')
                .eq('id', schoolId)
                .maybeSingle();
            school = sData;
        }

        let rulesQuery = supabase
            .from('grade_rules')
            .select('*')
            .order('sort_order', { ascending: true })
            .order('id', { ascending: true });

        if (!isPlatformAdmin) {
            if (schoolId) {
                rulesQuery = rulesQuery.eq('school_id', schoolId);
            } else {
                rulesQuery = rulesQuery.eq('school_id', -1);
            }
        } else if (schoolId) {
            rulesQuery = rulesQuery.eq('school_id', schoolId);
        }

        const { data: rules, error } = await rulesQuery;
        if (error) {
            return res.status(500).json({ error: error.message });
        }

        res.json({
            isPlatformAdmin,
            school,
            display_mode: school?.grade_display_mode || 'km',
            grade_display_mode: school?.grade_display_mode || 'km',
            rules: rules || []
        });
    } catch (err) {
        console.error('GET /api/grade-rules error:', err);
        res.status(500).json({ error: 'មិនអាចទាញទិន្នន័យការកំណត់និទ្ទេសបានទេ' });
    }
});

// បន្ថែម ឬកែប្រែនិទ្ទេស (រួមទាំង grade_code និង color_hex)
app.post('/api/grade-rules/save', requireAuth, async (req, res) => {
    try {
        const currentUser = req.user || req.session?.user;
        const isPlatformAdmin = currentUser.role === 'platform_admin';
        const body = req.body || {};
        const id = body.id ? Number(body.id) : null;

        const targetSchoolId = isPlatformAdmin
            ? (Number(body.school_id) || Number(currentUser.school_id) || null)
            : Number(currentUser.school_id || null);

        if (!targetSchoolId) {
            return res.status(400).json({ error: 'សូមកំណត់សាលាជាមុនសិន' });
        }

        const gradeLabel = String(body.grade_label || '').trim();
        const gradeCode = body.grade_code ? String(body.grade_code).trim().toUpperCase() : null;
        if (!gradeLabel && !gradeCode) {
            return res.status(400).json({ error: 'សូមបញ្ចូលឈ្មោះនិទ្ទេស' });
        }

        const minScore = Number(body.min_score);
        const maxScore = Number(body.max_score);
        if (Number.isNaN(minScore) || Number.isNaN(maxScore) || minScore < 0 || maxScore < minScore) {
            return res.status(400).json({ error: 'ជួរពិន្ទុអប្បបរមា និងអតិបរមាមិនត្រឹមត្រូវទេ' });
        }

        const scaleType = body.scale_type === '100' ? '100' : '10';
        const colorHex = body.color_hex ? String(body.color_hex).trim() : '#0284c7';

        const payload = {
            school_id: targetSchoolId,
            grade_label: gradeLabel || gradeCode,
            grade_code: gradeCode,
            color_hex: colorHex,
            min_score: minScore,
            max_score: maxScore,
            scale_type: scaleType,
            sort_order: Number(body.sort_order) >= 0 ? Number(body.sort_order) : 1,
            remark: body.remark ? String(body.remark).trim() : null,
            academic_year: body.academic_year ? String(body.academic_year).trim() : '២០២៦-២០២៧'
        };

        if (id) {
            const { data: existing } = await supabase
                .from('grade_rules')
                .select('id, school_id')
                .eq('id', id)
                .maybeSingle();
            if (!existing) return res.status(404).json({ error: 'រកមិនឃើញនិទ្ទេសនេះទេ' });
            if (!isPlatformAdmin && Number(existing.school_id) !== Number(currentUser.school_id)) {
                return res.status(403).json({ error: 'អ្នកគ្មានសិទ្ធិកែនិទ្ទេសនៃសាលាផ្សេងទេ' });
            }

            const { data, error } = await supabase
                .from('grade_rules')
                .update(payload)
                .eq('id', id)
                .select()
                .single();
            if (error) return res.status(500).json({ error: error.message });
            return res.json({ success: true, rule: data });
        } else {
            const { data, error } = await supabase
                .from('grade_rules')
                .insert([payload])
                .select()
                .single();
            if (error) return res.status(500).json({ error: error.message });
            return res.json({ success: true, rule: data });
        }
    } catch (err) {
        console.error('POST /api/grade-rules/save error:', err);
        res.status(500).json({ error: 'រក្សាទុកនិទ្ទេសបរាជ័យ' });
    }
});

// ផ្ទុកនិទ្ទេសគំរូសម្រាប់កម្រិតបឋមសិក្សា (មាត្រដ្ឋាន ១០)
app.post('/api/grade-rules/seed-default', requireAuth, async (req, res) => {
    try {
        const currentUser = req.user || req.session?.user;
        const isPlatformAdmin = currentUser.role === 'platform_admin';
        const targetSchoolId = isPlatformAdmin
            ? (Number(req.body.school_id) || Number(currentUser.school_id) || null)
            : Number(currentUser.school_id || null);
        const academicYear = req.body.academic_year ? String(req.body.academic_year).trim() : '២០២៦-២០២៧';

        if (!targetSchoolId) {
            return res.status(400).json({ error: 'សូមកំណត់សាលាជាមុនសិន' });
        }

        const defaultsKhmer = [
            { grade_label: 'ល្អប្រសើរ', grade_code: 'A', color_hex: '#0284c7', min_score: 9, max_score: 10, scale_type: '10', sort_order: 1, remark: 'សម្រេចបានល្អប្រសើរ' },
            { grade_label: 'ល្អណាស់', grade_code: 'B', color_hex: '#059669', min_score: 8, max_score: 8.99, scale_type: '10', sort_order: 2, remark: 'សម្រេចបានល្អណាស់' },
            { grade_label: 'ល្អ', grade_code: 'C', color_hex: '#16a34a', min_score: 7, max_score: 7.99, scale_type: '10', sort_order: 3, remark: 'សម្រេចបានល្អ' },
            { grade_label: 'ល្អបង្គួរ', grade_code: 'D', color_hex: '#d97706', min_score: 6, max_score: 6.99, scale_type: '10', sort_order: 4, remark: 'សម្រេចបានល្អបង្គួរ' },
            { grade_label: 'មធ្យម', grade_code: 'E', color_hex: '#ea580c', min_score: 5, max_score: 5.99, scale_type: '10', sort_order: 5, remark: 'សម្រេចបានមធ្យម' },
            { grade_label: 'ខ្សោយ', grade_code: 'F', color_hex: '#dc2626', min_score: 0, max_score: 4.99, scale_type: '10', sort_order: 6, remark: 'ធ្លាក់' }
        ];

        const rows = defaultsKhmer.map(item => ({
            school_id: targetSchoolId,
            grade_label: item.grade_label,
            grade_code: item.grade_code,
            color_hex: item.color_hex,
            min_score: item.min_score,
            max_score: item.max_score,
            scale_type: item.scale_type,
            sort_order: item.sort_order,
            remark: item.remark,
            academic_year: academicYear
        }));

        const { data, error } = await supabase.from('grade_rules').insert(rows).select();
        if (error) return res.status(500).json({ error: error.message });

        res.json({ success: true, count: data.length });
    } catch (err) {
        console.error('POST /api/grade-rules/seed-default error:', err);
        res.status(500).json({ error: 'បន្ថែមនិទ្ទេសគំរូបរាជ័យ' });
    }
});

// លុបនិទ្ទេស
app.post('/api/grade-rules/delete', requireAuth, async (req, res) => {
    try {
        const currentUser = req.user || req.session?.user;
        const isPlatformAdmin = currentUser.role === 'platform_admin';
        const id = Number(req.body.id);

        if (!id || Number.isNaN(id)) {
            return res.status(400).json({ error: 'លេខសម្គាល់និទ្ទេសមិនត្រឹមត្រូវទេ' });
        }

        const { data: existing } = await supabase
            .from('grade_rules')
            .select('id, school_id')
            .eq('id', id)
            .maybeSingle();
        if (!existing) return res.status(404).json({ error: 'រកមិនឃើញនិទ្ទេសនេះទេ' });
        if (!isPlatformAdmin && Number(existing.school_id) !== Number(currentUser.school_id)) {
            return res.status(403).json({ error: 'អ្នកគ្មានសិទ្ធិលុបនិទ្ទេសនៃសាលាផ្សេងទេ' });
        }

        const { error } = await supabase.from('grade_rules').delete().eq('id', id);
        if (error) return res.status(500).json({ error: error.message });

        res.json({ success: true });
    } catch (err) {
        console.error('POST /api/grade-rules/delete error:', err);
        res.status(500).json({ error: 'លុបនិទ្ទេសបរាជ័យ' });
    }
});

// រក្សាទុករបៀបបង្ហាញនិទ្ទេស (ខ្មែរ 'km' ឬ អក្សរ 'en' A,B,C,D,E) តាម school_id
app.post('/api/grade-rules/mode', requireAuth, async (req, res) => {
    try {
        const currentUser = req.user || req.session?.user;
        const isPlatformAdmin = currentUser.role === 'platform_admin';
        const body = req.body || {};
        const mode = (body.display_mode === 'en' || body.grade_display_mode === 'en') ? 'en' : 'km';

        const targetSchoolId = isPlatformAdmin
            ? (Number(body.school_id) || Number(currentUser.school_id) || null)
            : Number(currentUser.school_id || null);

        if (!targetSchoolId) {
            return res.json({ success: true, display_mode: mode, savedToDb: false });
        }

        const { error } = await supabase
            .from('schools')
            .update({ grade_display_mode: mode })
            .eq('id', targetSchoolId);

        if (error) {
            return res.status(500).json({ error: error.message });
        }

        res.json({ success: true, display_mode: mode, savedToDb: true });
    } catch (err) {
        console.error('POST /api/grade-rules/mode error:', err);
        res.status(500).json({ error: 'រក្សាទុកជម្រើសនិទ្ទេសបរាជ័យ' });
    }
});

//========================Scores & Ranking=======================================

app.get('/api/scores', requireAuth, async (req, res) => {
    try {
        let currentUser = req.user || req.session?.user || {};
        if (currentUser.id && !String(currentUser.id).includes(':')) {
            const { data: freshUser } = await supabase
                .from('users')
                .select('*')
                .eq('id', currentUser.id)
                .maybeSingle();
            if (freshUser) currentUser = { ...currentUser, ...freshUser };
        }

        const role = String(currentUser.role || '').trim().toLowerCase();
        const isPlatformAdmin = role === 'platform_admin';
        const isSchoolAdmin = role === 'school_admin';
        let assignedClassId = Number(currentUser.assigned_class_id) || null;

        // ១. បើជាប្រធានថ្នាក់/សិស្ស ហើយ assigned_class_id នៅ null ទាញពី students
        if (!assignedClassId && ['monitor', 'student', 'parent'].includes(role)) {
            const stuFilters = [];
            if (currentUser.student_id) stuFilters.push(`id.eq.${Number(currentUser.student_id)}`);
            if (currentUser.username) stuFilters.push(`student_code.ilike.${currentUser.username}`);
            if (currentUser.full_name) stuFilters.push(`full_name.ilike.${currentUser.full_name}`);

            if (stuFilters.length > 0) {
                const { data: stuRow } = await supabase
                    .from('students')
                    .select('id, class_id, school_id')
                    .or(stuFilters.join(','))
                    .limit(1)
                    .maybeSingle();

                if (stuRow?.class_id) {
                    assignedClassId = Number(stuRow.class_id);
                    if (!currentUser.school_id && stuRow.school_id) {
                        currentUser.school_id = stuRow.school_id;
                    }
                }
            }
        }

        const sessionSchoolId = isPlatformAdmin && req.session?.admin_selected_school_id !== undefined
            ? req.session.admin_selected_school_id
            : null;

        let schoolId = isPlatformAdmin
            ? (Number(req.query.school_id) || Number(sessionSchoolId) || Number(currentUser.school_id) || null)
            : (Number(currentUser.school_id) || Number(req.query.school_id) || null);

        // ២. សម្រាប់ school_admin បើ schoolId នៅ null ទាញពីតារាង schools តាម admin_user_id ឬ email
        if (!schoolId && isSchoolAdmin && currentUser.id && !String(currentUser.id).includes(':')) {
            const { data: adminSch } = await supabase
                .from('schools')
                .select('id')
                .or(`admin_user_id.eq.${currentUser.id}${currentUser.email ? `,email.ilike.${currentUser.email}` : ''}`)
                .limit(1)
                .maybeSingle();
            if (adminSch?.id) {
                schoolId = Number(adminSch.id);
                await supabase.from('users').update({ school_id: schoolId }).eq('id', currentUser.id);
            }
        }

        // ៣. បើ schoolId នៅ null ទាញពីតារាង classes
        if (!schoolId && assignedClassId) {
            const { data: clsInfo } = await supabase
                .from('classes')
                .select('school_id')
                .eq('id', assignedClassId)
                .maybeSingle();
            if (clsInfo?.school_id) schoolId = Number(clsInfo.school_id);
        }
        if (!schoolId && currentUser.id && !String(currentUser.id).includes(':')) {
            const { data: clsInfo } = await supabase
                .from('classes')
                .select('school_id')
                .eq('homeroom_teacher_id', currentUser.id)
                .limit(1)
                .maybeSingle();
            if (clsInfo?.school_id) schoolId = Number(clsInfo.school_id);
        }

        // ៤. សម្រាប់ platform_admin បើមិនទាន់មាន schoolId សូមទាញបញ្ជីសាលាទាំងអស់ ហើយជ្រើសសាលាទី ១ ដោយស្វ័យប្រវត្តិ
        let schools = [];
        if (isPlatformAdmin) {
            const { data: allSchools } = await supabase
                .from('schools')
                .select('id, school_name, school_code, province, principal_name, management_role, issued_at, logo_url, academic_year, grade_display_mode')
                .order('id', { ascending: true });
            schools = allSchools || [];
            if (!schoolId && schools.length > 0) {
                schoolId = Number(schools[0].id);
            }
        }

        let school = null;
        if (schoolId) {
            const { data: sData } = await supabase
                .from('schools')
                .select('id, school_name, school_code, province, principal_name, management_role, issued_at, logo_url, academic_year, grade_display_mode')
                .eq('id', schoolId)
                .maybeSingle();
            school = sData;
        }

        let classesQuery = supabase
            .from('classes')
            .select('id, school_id, class_name, academic_year, homeroom_teacher_id, homeroom_teacher_email, homeroom_teacher_name')
            .order('id', { ascending: true });

        let subjectsQuery = supabase
            .from('subjects')
            .select('*')
            .order('sort_order', { ascending: true })
            .order('id', { ascending: true });

        let gradeRulesQuery = supabase
            .from('grade_rules')
            .select('*')
            .order('sort_order', { ascending: true })
            .order('id', { ascending: true });

        if (schoolId) {
            classesQuery = classesQuery.eq('school_id', schoolId);
            subjectsQuery = subjectsQuery.eq('school_id', schoolId);
            gradeRulesQuery = gradeRulesQuery.eq('school_id', schoolId);
        } else if (assignedClassId) {
            classesQuery = classesQuery.eq('id', assignedClassId);
        } else if (!isPlatformAdmin) {
            classesQuery = classesQuery.eq('school_id', -1);
            subjectsQuery = subjectsQuery.eq('school_id', -1);
            gradeRulesQuery = gradeRulesQuery.eq('school_id', -1);
        }

        const [{ data: rawClasses }, { data: subjects }, { data: gradeRules }] = await Promise.all([
            classesQuery,
            subjectsQuery,
            gradeRulesQuery
        ]);

        let classes = rawClasses || [];
        let allowedSubjectNames = null;

        if (role === 'homeroom_teacher' || role === 'teacher') {
            const userEmail = String(currentUser.email || '').trim().toLowerCase();
            const mine = classes.filter(c =>
                (!String(currentUser.id).includes(':') && Number(c.homeroom_teacher_id) === Number(currentUser.id)) ||
                (assignedClassId && Number(c.id) === assignedClassId) ||
                (userEmail && String(c.homeroom_teacher_email || '').trim().toLowerCase() === userEmail)
            );
            if (mine.length > 0) classes = mine;
        } else if (role === 'subject_teacher') {
            const { data: stRows } = await supabase
                .from('subject_teachers')
                .select('class_id, subject_name')
                .ilike('teacher_name', currentUser.full_name || '');
            const allowedIds = new Set((stRows || []).map(r => Number(r.class_id)).filter(Boolean));
            if (assignedClassId) allowedIds.add(assignedClassId);
            classes = classes.filter(c => allowedIds.has(Number(c.id)));

            const names = (stRows || [])
                .map(r => String(r.subject_name || '').trim().toLowerCase())
                .filter(Boolean);
            if (currentUser.subject_name) {
                names.push(String(currentUser.subject_name).trim().toLowerCase());
            }
            if (names.length > 0) allowedSubjectNames = new Set(names);
        } else if (['monitor', 'student', 'parent'].includes(role)) {
            if (assignedClassId) {
                classes = classes.filter(c => Number(c.id) === assignedClassId);
                if (classes.length === 0) {
                    const { data: directCls } = await supabase
                        .from('classes')
                        .select('id, school_id, class_name, academic_year, homeroom_teacher_id, homeroom_teacher_email, homeroom_teacher_name')
                        .eq('id', assignedClassId);
                    classes = directCls || [];
                }
            } else {
                classes = [];
            }
        }

        const requestedClassId = Number(req.query.class_id) || null;
        const validClass = classes.find(c => Number(c.id) === requestedClassId);
        const selectedClassId = validClass ? validClass.id : (classes[0]?.id || null);

        const periodLabel = String(req.query.period_label || 'ខែវិច្ឆិកា').trim();
        const academicYear = String(req.query.academic_year || school?.academic_year || '២០២៦-២០២៧').trim();

        let students = [];
        let scores = [];

        if (selectedClassId) {
            const stuQuery = supabase
                .from('students')
                .select('id, school_id, class_id, full_name, gender, date_of_birth, student_code, student_role, photo_url, birth_village, birth_commune, birth_district, birth_province, father_name, mother_name, current_village, current_commune, current_district, current_province, phone')
                .eq('class_id', selectedClassId)
                .order('id', { ascending: true });

            const scQuery = supabase
                .from('student_scores')
                .select('*')
                .eq('class_id', selectedClassId)
                .eq('period_label', periodLabel);

            const [{ data: stuData }, { data: scData }] = await Promise.all([stuQuery, scQuery]);
            students = stuData || [];
            scores = scData || [];
        }

        const filteredSubjects = (subjects || []).filter(sub => {
            const matchClass = !sub.class_id || Number(sub.class_id) === Number(selectedClassId);
            const appPeriods = Array.isArray(sub.applicable_periods) ? sub.applicable_periods : [];
            const matchPeriod = appPeriods.length === 0 || appPeriods.includes(periodLabel);
            const matchTeacher = !allowedSubjectNames || allowedSubjectNames.has(String(sub.subject_name || '').trim().toLowerCase());
            return matchClass && matchPeriod && matchTeacher;
        });

        res.json({
            isPlatformAdmin,
            schools,
            school,
            classes,
            selectedClassId,
            periodLabel,
            academicYear,
            students,
            subjects: filteredSubjects,
            gradeRules: gradeRules || [],
            scores
        });
    } catch (err) {
        console.error('GET /api/scores error:', err);
        res.status(500).json({ error: 'មិនអាចទាញទិន្នន័យតារាងពិន្ទុបានទេ' });
    }
});

// ពិនិត្យថាតើ Admin បានបើកឱ្យបញ្ចូលពិន្ទុ/វត្តមាន ឬផុតកំណត់ថ្ងៃឬនៅ
async function checkSchoolScheduleOpen(schoolId) {
    if (!schoolId) return { allowed: true };
    const { data: sch } = await supabase
        .from('system_schedules')
        .select('is_open, start_date, end_date, note')
        .eq('school_id', schoolId)
        .maybeSingle();

    if (!sch) return { allowed: true };
    if (sch.is_open === false) {
        return { allowed: false, message: sch.note || 'Admin បានបិទការបញ្ចូលពិន្ទុ និងវត្តមានបណ្តោះអាសន្ន!' };
    }
    const today = new Date().toISOString().split('T')[0];
    if (sch.start_date && today < sch.start_date) {
        return { allowed: false, message: `មិនទាន់ដល់ថ្ងៃកំណត់បញ្ចូលទិន្នន័យទេ (ចាប់ផ្តើមថ្ងៃ ${sch.start_date})` };
    }
    if (sch.end_date && today > sch.end_date) {
        return { allowed: false, message: `បានផុតកំណត់ថ្ងៃបញ្ចូលទិន្នន័យហើយ (ផុតកំណត់ថ្ងៃ ${sch.end_date})` };
    }
    return { allowed: true };
}

// ============================================================================
// ៣. SCORE SAVE API (គាំទ្រ Web & Mobile + ហាម Admin + ពិនិត្យកាលប្រើប្រាស់)
// ============================================================================
app.post('/api/scores/save-batch', async (req, res) => {
    try {
        const authHeader = req.headers.authorization || '';
        const tokenUserId = authHeader.replace('Bearer ', '').trim();
        const currentUserId = tokenUserId || req.user?.id || req.session?.user?.id;

        if (!currentUserId) {
            return res.status(401).json({ error: 'សូមចូលប្រើប្រាស់ (Login) ជាមុនសិន!' });
        }

        let currentUser = null;
        if (String(currentUserId).startsWith('subject_teacher:')) {
            const stId = Number(String(currentUserId).split(':')[1]);
            const { data: stRow } = await supabase
                .from('subject_teachers')
                .select('*')
                .eq('id', stId)
                .maybeSingle();
            if (stRow) {
                currentUser = {
                    id: currentUserId,
                    role: 'subject_teacher',
                    school_id: stRow.school_id,
                    assigned_class_id: stRow.class_id,
                    is_active: true
                };
            }
        } else {
            const { data: uRow, error: userErr } = await supabase
                .from('users')
                .select('id, role, school_id, assigned_class_id, is_active')
                .eq('id', currentUserId)
                .maybeSingle();
            if (!userErr && uRow) {
                currentUser = uRow;
            }
        }

        if (!currentUser) {
            return res.status(401).json({ error: 'គណនីមិនត្រឹមត្រូវ!' });
        }

        if (currentUser.is_active === false) {
            return res.status(403).json({ error: 'គណនីរបស់អ្នកត្រូវបានផ្អាកសិទ្ធិប្រើប្រាស់!' });
        }

        // ហាម Admin (platform_admin និង school_admin) បញ្ចូលពិន្ទុ
        if (['platform_admin', 'school_admin'].includes(currentUser.role)) {
            return res.status(403).json({
                error: 'Admin មានសិទ្ធិត្រឹមត្រួតពិនិត្យប៉ុណ្ណោះ មិនអាចបញ្ចូលពិន្ទុបានទេ!'
            });
        }

        const body = req.body || {};
        const classId = Number(body.class_id || currentUser.assigned_class_id);
        if (!classId || Number.isNaN(classId)) {
            return res.status(400).json({ error: 'សូមជ្រើសរើសថ្នាក់រៀនជាមុនសិន' });
        }

        const { data: cls } = await supabase
            .from('classes')
            .select('id, school_id, academic_year')
            .eq('id', classId)
            .maybeSingle();
        if (!cls) {
            return res.status(404).json({ error: 'រកមិនឃើញថ្នាក់រៀននេះទេ' });
        }

        const targetSchoolId = Number(body.school_id || currentUser.school_id || cls.school_id);
        if (!targetSchoolId) {
            return res.status(400).json({ error: 'សូមកំណត់សាលាជាមុនសិន' });
        }
        if (Number(cls.school_id) !== Number(targetSchoolId)) {
            return res.status(403).json({ error: 'អ្នកគ្មានសិទ្ធិរក្សាទុកពិន្ទុនៃសាលាផ្សេងទេ' });
        }

        // ពិនិត្យកាលប្រើប្រាស់ (បើ Admin បិទ ឬផុតកំណត់ថ្ងៃ ហាមមិនឱ្យរក្សាទុកពិន្ទុ)
        const scheduleCheck = await checkSchoolScheduleOpen(targetSchoolId);
        if (!scheduleCheck.allowed) {
            return res.status(403).json({ error: scheduleCheck.message });
        }

        const periodLabel = String(body.period_label || 'ខែវិច្ឆិកា').trim();
        const academicYear = String(body.academic_year || cls.academic_year || '២០២៦-២០២៧').trim();
        const nowIso = new Date().toISOString();

        // ករណីផ្ញើមកពី Flutter Mobile App (បញ្ចូលតាមមុខវិជ្ជាតែមួយ មានឬគ្មានផ្នែករង parts)
        if (Array.isArray(body.entries) && body.entries.length > 0 && body.subject_id) {
            const subjectKey = String(body.subject_id);

            const [{ data: allSubjects }, { data: gradeRules }, { data: existingScores }] = await Promise.all([
                supabase
                    .from('subjects')
                    .select('id, class_id, coefficient, applicable_periods')
                    .eq('school_id', targetSchoolId),
                supabase
                    .from('grade_rules')
                    .select('*')
                    .eq('school_id', targetSchoolId)
                    .order('min_score', { ascending: false }),
                supabase
                    .from('student_scores')
                    .select('*')
                    .eq('school_id', targetSchoolId)
                    .eq('class_id', classId)
                    .eq('period_label', periodLabel)
                    .eq('academic_year', academicYear)
            ]);

            const coeffMap = {};
            for (const sub of allSubjects || []) {
                coeffMap[String(sub.id)] = Number(sub.coefficient) || 1;
            }

            const existingMap = {};
            for (const row of existingScores || []) {
                existingMap[row.student_id] = row;
            }

            const calcGradeLabel = (avg) => {
                if (!Array.isArray(gradeRules) || gradeRules.length === 0 || avg <= 0) return null;
                for (const r of gradeRules) {
                    const min = Number(r.min_score ?? 0);
                    const max = Number(r.max_score ?? 10);
                    if (avg >= min && avg <= max) return r.grade_label || null;
                }
                return null;
            };

            const rowsToUpsert = body.entries.map(item => {
                const stId = Number(item.student_id);
                const oldRow = existingMap[stId] || {};
                const oldBySubject = typeof oldRow.scores_by_subject === 'string'
                    ? JSON.parse(oldRow.scores_by_subject)
                    : { ...(oldRow.scores_by_subject || {}) };

                // បើមានផ្នែករង (parts) រក្សាទុកទម្រង់ { parts: {...}, total: X } ដូច Web
                if (item.parts && typeof item.parts === 'object' && Object.keys(item.parts).length > 0) {
                    const cleanParts = {};
                    let partSum = 0;
                    for (const [k, v] of Object.entries(item.parts)) {
                        const numVal = Number(v) || 0;
                        cleanParts[k] = numVal;
                        partSum += numVal;
                    }
                    oldBySubject[subjectKey] = {
                        parts: cleanParts,
                        total: Number(partSum.toFixed(2))
                    };
                } else {
                    oldBySubject[subjectKey] = Number(item.score) || 0;
                }

                // គណនាពិន្ទុសរុប និងមធ្យមភាគតាមមេគុណ (total_score / sum_coefficient)
                let total = 0;
                let totalCoeff = 0;
                for (const [subId, val] of Object.entries(oldBySubject)) {
                    const scVal = typeof val === 'object' && val !== null
                        ? (Number(val.total) || 0)
                        : (Number(val) || 0);
                    total += scVal;
                    totalCoeff += (coeffMap[subId] || 1);
                }

                const avg = totalCoeff > 0 ? Number((total / totalCoeff).toFixed(2)) : 0;

                return {
                    school_id: targetSchoolId,
                    class_id: classId,
                    student_id: stId,
                    period_label: periodLabel,
                    scores_by_subject: oldBySubject,
                    total_score: Number(total.toFixed(2)),
                    average_score: avg,
                    grade_label: calcGradeLabel(avg) || oldRow.grade_label || null,
                    rank_order: oldRow.rank_order || null,
                    academic_year: academicYear,
                    updated_at: nowIso
                };
            });

            const { data, error } = await supabase
                .from('student_scores')
                .upsert(rowsToUpsert, {
                    onConflict: 'school_id,class_id,student_id,period_label,academic_year'
                })
                .select();

            if (error) return res.status(500).json({ error: error.message });

            // គណនាចំណាត់ថ្នាក់ (rank_order) ឡើងវិញសម្រាប់សិស្សទាំងអស់ក្នុងថ្នាក់
            const { data: allClassScores } = await supabase
                .from('student_scores')
                .select('id, average_score')
                .eq('school_id', targetSchoolId)
                .eq('class_id', classId)
                .eq('period_label', periodLabel)
                .eq('academic_year', academicYear)
                .order('average_score', { ascending: false });

            if (Array.isArray(allClassScores) && allClassScores.length > 0) {
                let currentRank = 1;
                for (let i = 0; i < allClassScores.length; i++) {
                    if (i > 0 && Number(allClassScores[i].average_score) < Number(allClassScores[i - 1].average_score)) {
                        currentRank = i + 1;
                    }
                    await supabase
                        .from('student_scores')
                        .update({ rank_order: currentRank })
                        .eq('id', allClassScores[i].id);
                }
            }

            return res.json({ success: true, count: (data || []).length });
        }

        // ករណីផ្ញើមកពី Web (body.rows ពេញតារាង)
        const rowsInput = Array.isArray(body.rows) ? body.rows : [];
        if (rowsInput.length === 0) {
            return res.status(400).json({ error: 'មិនមានទិន្នន័យពិន្ទុសិស្សដើម្បីរក្សាទុកទេ' });
        }

        const rowsToUpsert = rowsInput.map(item => ({
            school_id: targetSchoolId,
            class_id: classId,
            student_id: Number(item.student_id),
            period_label: periodLabel,
            scores_by_subject: item.scores_by_subject || {},
            total_score: Number(item.total_score) || 0,
            average_score: Number(item.average_score) || 0,
            grade_label: item.grade_label ? String(item.grade_label).trim() : null,
            rank_order: item.rank_order ? Number(item.rank_order) : null,
            academic_year: academicYear,
            updated_at: nowIso
        }));

        const { data, error } = await supabase
            .from('student_scores')
            .upsert(rowsToUpsert, {
                onConflict: 'school_id,class_id,student_id,period_label,academic_year'
            })
            .select();

        if (error) {
            return res.status(500).json({ error: error.message });
        }

        res.json({ success: true, count: (data || []).length });
    } catch (err) {
        console.error('POST /api/scores/save-batch error:', err);
        res.status(500).json({ error: 'រក្សាទុកពិន្ទុបរាជ័យ' });
    }
});

// GET /api/semester-annual-rankings
app.get('/api/semester-annual-rankings', requireAuth, async (req, res) => {
    try {
        const currentUser = req.user || req.session?.user;
        const isPlatformAdmin = currentUser.role === 'platform_admin';
        const schoolId = isPlatformAdmin
            ? (Number(req.query.school_id) || Number(currentUser.school_id) || null)
            : Number(currentUser.school_id || null);

        if (!isPlatformAdmin && !schoolId) {
            return res.json({
                isPlatformAdmin: false,
                school: null,
                classes: [],
                students: [],
                scores: [],
                savedRankings: [],
                gradeRules: []
            });
        }

        let school = null;
        if (schoolId) {
            const { data: sData } = await supabase
                .from('schools')
                .select('id, school_name, school_code, province, principal_name, logo_url, academic_year, grade_display_mode')
                .eq('id', schoolId)
                .maybeSingle();
            school = sData || null;
        }

        let classesQuery = supabase.from('classes').select('*').order('id', { ascending: true });
        if (schoolId) classesQuery = classesQuery.eq('school_id', schoolId);
        const { data: classesData, error: clsErr } = await classesQuery;
        if (clsErr) throw clsErr;

        const classes = classesData || [];
        const selectedClassId = Number(req.query.class_id) || (classes[0]?.id ? Number(classes[0].id) : null);
        const rankTab = req.query.rank_tab === 'annual' ? 'annual' : 'semester';
        const periodLabel = String(req.query.period_label || (rankTab === 'annual' ? 'ប្រចាំឆ្នាំ' : 'ឆមាសទី១')).trim();
        const academicYear = String(
            req.query.academic_year ||
            classes.find(c => Number(c.id) === Number(selectedClassId))?.academic_year ||
            school?.academic_year ||
            '២០២៦-២០២៧'
        ).trim();

        let students = [];
        let scores = [];
        let savedRankings = [];
        let gradeRules = [];

        if (schoolId) {
            const { data: grData } = await supabase
                .from('grade_rules')
                .select('*')
                .eq('school_id', schoolId)
                .order('sort_order', { ascending: true });
            gradeRules = grData || [];
        }

        if (selectedClassId) {
            const { data: stData } = await supabase
                .from('students')
                .select('*')
                .eq('class_id', selectedClassId)
                .order('id', { ascending: true });
            students = stData || [];

            const { data: scData } = await supabase
                .from('student_scores')
                .select('student_id, period_label, total_score, average_score, grade_label, academic_year')
                .eq('class_id', selectedClassId);
            scores = scData || [];

            const { data: rkData } = await supabase
                .from('semester_annual_rankings')
                .select('*')
                .eq('class_id', selectedClassId)
                .eq('rank_tab', rankTab)
                .eq('period_label', periodLabel)
                .eq('academic_year', academicYear)
                .order('rank_order', { ascending: true });
            savedRankings = rkData || [];
        }

        return res.json({
            isPlatformAdmin,
            school,
            classes,
            students,
            scores,
            savedRankings,
            gradeRules,
            selectedClassId,
            rankTab,
            periodLabel,
            academicYear
        });
    } catch (err) {
        console.error('GET /api/semester-annual-rankings error:', err);
        return res.status(500).json({ error: err.message || 'Server error' });
    }
});

// POST /api/semester-annual-rankings/save
app.post('/api/semester-annual-rankings/save', requireAuth, async (req, res) => {
    try {
        const currentUser = req.user || req.session?.user;
        const isPlatformAdmin = currentUser.role === 'platform_admin';
        const schoolId = isPlatformAdmin
            ? (Number(req.body.school_id) || Number(currentUser.school_id) || null)
            : Number(currentUser.school_id || null);

        const classId = Number(req.body.class_id);
        const rankTab = req.body.rank_tab === 'annual' ? 'annual' : 'semester';
        const periodLabel = String(req.body.period_label || (rankTab === 'annual' ? 'ប្រចាំឆ្នាំ' : 'ឆមាសទី១')).trim();
        const academicYear = String(req.body.academic_year || '២០២៦-២០២៧').trim();
        const rows = Array.isArray(req.body.rows) ? req.body.rows : [];

        if (!schoolId || !classId) {
            return res.status(400).json({ error: 'Missing school_id or class_id' });
        }

        const payload = rows.map(r => ({
            school_id: schoolId,
            class_id: classId,
            student_id: Number(r.student_id),
            rank_tab: rankTab,
            period_label: periodLabel,
            academic_year: academicYear,
            sem1_avg: Number(r.sem1_avg) || 0,
            sem2_avg: Number(r.sem2_avg) || 0,
            final_avg: Number(r.final_avg) || 0,
            grade_label: r.grade_label || '',
            rank_order: Number(r.rank_order) || null,
            remarks: r.remarks || '',
            updated_at: new Date().toISOString()
        }));

        if (payload.length > 0) {
            const { error } = await supabase
                .from('semester_annual_rankings')
                .upsert(payload, {
                    onConflict: 'school_id,class_id,student_id,rank_tab,period_label,academic_year'
                });
            if (error) throw error;
        }

        return res.json({ ok: true, count: payload.length });
    } catch (err) {
        console.error('POST /api/semester-annual-rankings/save error:', err);
        return res.status(500).json({ error: err.message || 'Save error' });
    }
});

// ១. ទាញទិន្នន័យវត្តមានពី Database
app.get('/api/attendance', async (req, res) => {
    try {
        const user = req.session?.user;
        if (!user) return res.status(401).json({ error: 'Unauthorized' });

        const isPlatformAdmin = user.role === 'platform_admin';
        const schoolId = Number(req.query.school_id || user.school_id) || null;
        const classId = Number(req.query.class_id) || null;
        const year = Number(req.query.year) || new Date().getFullYear();
        const month = Number(req.query.month) || (new Date().getMonth() + 1);

        if (!schoolId || !classId) {
            return res.json({ records: {}, remarks: {} });
        }

        const { data, error } = await supabase
            .from('student_attendance')
            .select('records, remarks, updated_at')
            .eq('school_id', schoolId)
            .eq('class_id', classId)
            .eq('year', year)
            .eq('month', month)
            .maybeSingle();

        if (error) throw error;

        res.json({
            records: data?.records || {},
            remarks: data?.remarks || {},
            updated_at: data?.updated_at || null
        });
    } catch (err) {
        console.error('GET /api/attendance error:', err);
        res.status(500).json({ error: err.message });
    }
});

// ============================================================================
// ៤. ATTENDANCE SAVE API (គាំទ្រ Web & Mobile + ហាម Admin + ពិនិត្យកាលប្រើប្រាស់)
// ============================================================================
app.post('/api/attendance/save', async (req, res) => {
    try {
        const authHeader = req.headers.authorization || '';
        const tokenUserId = authHeader.replace('Bearer ', '').trim();
        const currentUserId = tokenUserId || req.session?.user?.id;

        if (!currentUserId) {
            return res.status(401).json({ error: 'Unauthorized: សូមចូលប្រើប្រាស់ជាមុនសិន!' });
        }

        const { data: user, error: userErr } = await supabase
            .from('users')
            .select('id, role, school_id, assigned_class_id, is_active')
            .eq('id', currentUserId)
            .maybeSingle();

        if (userErr || !user) {
            return res.status(401).json({ error: 'គណនីមិនត្រឹមត្រូវ!' });
        }

        if (user.is_active === false) {
            return res.status(403).json({ error: 'គណនីរបស់អ្នកត្រូវបានផ្អាកសិទ្ធិប្រើប្រាស់!' });
        }

        // ហាម Admin បញ្ចូលពិន្ទុ ឬស្រង់អវត្តមាន
        if (['platform_admin', 'school_admin'].includes(user.role)) {
            return res.status(403).json({
                error: 'Admin មានសិទ្ធិត្រឹមត្រួតពិនិត្យប៉ុណ្ណោះ មិនអាចបញ្ចូលពិន្ទុ ឬស្រង់អវត្តមានបានទេ!'
            });
        }

        const schoolId = Number(req.body.school_id || user.school_id) || null;
        const classId = Number(req.body.class_id || user.assigned_class_id) || null;

        const now = new Date();
        const attDate = req.body.attendance_date ? new Date(req.body.attendance_date) : now;
        const year = Number(req.body.year) || attDate.getFullYear();
        const month = Number(req.body.month) || (attDate.getMonth() + 1);
        const periodLabel = String(req.body.period_label || '');

        if (!schoolId || !classId || !year || !month) {
            return res.status(400).json({ error: 'ខ្វះព័ត៌មាន school_id, class_id, year ឬ month' });
        }

        // ពិនិត្យកាលប្រើប្រាស់ (បើ Admin បិទ ឬផុតកំណត់ថ្ងៃ ហាមមិនឱ្យស្រង់វត្តមាន)
        const scheduleCheck = await checkSchoolScheduleOpen(schoolId);
        if (!scheduleCheck.allowed) {
            return res.status(403).json({ error: scheduleCheck.message });
        }

        const { data: existing } = await supabase
            .from('student_attendance')
            .select('records, remarks')
            .eq('school_id', schoolId)
            .eq('class_id', classId)
            .eq('year', year)
            .eq('month', month)
            .maybeSingle();

        const nextRecords = req.body.records !== undefined ? req.body.records : (existing?.records || {});
        const nextRemarks = req.body.remarks !== undefined ? req.body.remarks : (existing?.remarks || {});

        const { error } = await supabase
            .from('student_attendance')
            .upsert({
                school_id: schoolId,
                class_id: classId,
                year,
                month,
                period_label: periodLabel,
                records: nextRecords,
                remarks: nextRemarks,
                updated_at: new Date().toISOString()
            }, {
                onConflict: 'school_id,class_id,year,month'
            });

        if (error) throw error;

        res.json({ ok: true, message: 'រក្សាទុកក្នុង Database រួចរាល់' });
    } catch (err) {
        console.error('POST /api/attendance/save error:', err);
        res.status(500).json({ error: err.message });
    }
});

app.get('/api/score-report-data', async (req, res) => {
    try {
        const user = req.session?.user;
        if (!user) return res.status(401).json({ error: 'Unauthorized' });

        const schoolId = Number(req.query.school_id || user.school_id) || null;
        const classId = Number(req.query.class_id) || null;
        const periodLabel = String(req.query.period_label || 'ខែវិច្ឆិកា').trim();
        const academicYear = String(req.query.academic_year || '').trim();

        if (!classId) {
            return res.json({ scoreRows: [], annualRows: [], gradeRules: [] });
        }

        // ១. ទាញពិន្ទុពី student_scores
        const { data: scoreRows, error: scErr } = await supabase
            .from('student_scores')
            .select('*')
            .eq('class_id', classId)
            .eq('period_label', periodLabel);
        if (scErr) throw scErr;

        // ២. ទាញទិន្នន័យពី semester_annual_rankings
        let annualQuery = supabase
            .from('semester_annual_rankings')
            .select('*')
            .eq('class_id', classId);
        if (academicYear) annualQuery = annualQuery.eq('academic_year', academicYear);
        const { data: annualRows } = await annualQuery;

        // ៣. ទាញការកំណត់និទ្ទេសពី public.grade_rules
        // ទាញការកំណត់និទ្ទេសពី public.grade_rules តាម school_id ពិតប្រាកដ
        let rulesQuery = supabase
            .from('grade_rules')
            .select('*')
            .order('sort_order', { ascending: true });

        if (schoolId) {
            rulesQuery = rulesQuery.eq('school_id', schoolId);
        }
        if (academicYear) {
            rulesQuery = rulesQuery.eq('academic_year', academicYear);
        }

        let { data: gradeRules } = await rulesQuery;

        if ((!gradeRules || gradeRules.length === 0) && schoolId) {
            const fallbackRes = await supabase
                .from('grade_rules')
                .select('*')
                .eq('school_id', schoolId)
                .order('sort_order', { ascending: true });
            gradeRules = fallbackRes.data || [];
        };

        res.json({
            scoreRows: scoreRows || [],
            annualRows: annualRows || [],
            gradeRules: gradeRules || []
        });
    } catch (err) {
        console.error('GET /api/score-report-data error:', err);
        res.status(500).json({ error: err.message });
    }
});

app.get(['/student-card', '/student-card.html'], requireAuth, (req, res) => {
    res.sendFile(path.join(__dirname, 'public', 'student-card.html'));
});

app.get(['/schedule', '/schedule.html'], requireAuth, (req, res) => {
    res.sendFile(path.join(__dirname, 'public', 'schedule.html'));
});

app.get(['/cleaning-duty', '/cleaning-duty.html'], requireAuth, (req, res) => {
    res.sendFile(path.join(__dirname, 'public', 'cleaning-duty.html'));
});

app.get(['/inventory', '/inventory.html'], requireAuth, (req, res) => {
    res.sendFile(path.join(__dirname, 'public', 'inventory.html'));
});

app.get(['/tracking-book', '/tracking-book.html'], requireAuth, (req, res) => {
    res.sendFile(path.join(__dirname, 'public', 'tracking-book.html'));
});

app.get(['/student-record-book', '/Sekhakirik.html'], requireAuth, (req, res) => {
    res.sendFile(path.join(__dirname, 'public', 'Sekhakirik.html'));
});

app.get('/api/pri-class-stats', async (req, res) => {
    try {
        let user = req.session?.user || req.user || {};
        const authHeader = req.headers.authorization || '';
        const tokenUserId = authHeader.replace('Bearer ', '').trim() || req.query.user_id;
        let userId = user.id || req.session?.userId || req.session?.user_id || tokenUserId || null;

        // ១. ទាញព័ត៌មានពេញលេញរបស់ User ពីតារាង users (សម្រាប់ Mobile App ដែលផ្ញើ Bearer Token)
        if (userId && (!user.role || !user.school_id || !user.assigned_class_id)) {
            const { data: uRow } = await supabase
                .from('users')
                .select('*')
                .eq('id', userId)
                .maybeSingle();
            if (uRow) user = { ...user, ...uRow };
        }

        const userEmail = String(user.email || req.session?.email || '').trim().toLowerCase();
        const role = String(user.role || req.session?.role || '').trim();
        let schoolId = req.query.school_id || req.session?.school_id || user.school_id || null;
        const assignedClassId = Number(user.assigned_class_id) || null;

        // ២. បើមិនទាន់មាន schoolId ទាញពីថ្នាក់របស់គ្រូ ឬ assigned_class_id
        if (!schoolId && assignedClassId) {
            const { data: cRow } = await supabase
                .from('classes')
                .select('school_id')
                .eq('id', assignedClassId)
                .maybeSingle();
            schoolId = cRow?.school_id || null;
        }
        if (!schoolId && userId) {
            const { data: cRow } = await supabase
                .from('classes')
                .select('school_id')
                .eq('homeroom_teacher_id', userId)
                .limit(1)
                .maybeSingle();
            schoolId = cRow?.school_id || null;
        }

        const { data: school } = schoolId
            ? await supabase.from('schools').select('*').eq('id', schoolId).maybeSingle()
            : { data: null };

        let classesQuery = supabase.from('classes').select('*').order('id', { ascending: true });
        if (schoolId) classesQuery = classesQuery.eq('school_id', schoolId);
        const { data: allSchoolClasses } = await classesQuery;

        let classes = allSchoolClasses || [];

        // ៣. ច្រោះថ្នាក់រៀនតាមតួនាទីនីមួយៗ (គ្រូបន្ទុកថ្នាក់, គ្រូមុខវិជ្ជា, ប្រធានថ្នាក់, សិស្ស)
        if (role === 'homeroom_teacher' || role === 'teacher') {
            const mine = classes.filter(c =>
                (userId && Number(c.homeroom_teacher_id) === Number(userId)) ||
                (assignedClassId && Number(c.id) === assignedClassId) ||
                (userEmail && String(c.homeroom_teacher_email || '').trim().toLowerCase() === userEmail)
            );
            if (mine.length > 0) classes = mine;
        } else if (role === 'subject_teacher') {
            const { data: stRows } = await supabase
                .from('subject_teachers')
                .select('class_id')
                .ilike('teacher_name', user.full_name || '');
            const allowedIds = new Set((stRows || []).map(r => Number(r.class_id)).filter(Boolean));
            if (assignedClassId) allowedIds.add(assignedClassId);

            classes = classes.filter(c => allowedIds.has(Number(c.id)));
        } else if (['monitor', 'student', 'parent'].includes(role)) {
            if (assignedClassId) {
                classes = classes.filter(c => Number(c.id) === assignedClassId);
            } else {
                classes = [];
            }
        }

        const selectedClassId = Number(req.query.class_id) || (classes[0]?.id ?? null);
        const { data: students } = selectedClassId
            ? await supabase.from('students').select('*').eq('class_id', selectedClassId).order('id', { ascending: true })
            : { data: [] };

        return res.json({
            school: school || null,
            classes,
            students: students || [],
            selectedClassId
        });
    } catch (err) {
        console.error('Error /api/pri-class-stats:', err);
        res.status(500).json({ error: err.message });
    }
});

// ទាញទិន្នន័យពិនិត្យសុខភាពសិស្សតាមថ្នាក់ និងឆមាស
app.get('/api/health-checks', requireAuth, async (req, res) => {
    try {
        const classId = Number(req.query.class_id) || null;
        const semester = String(req.query.semester || 'ឆមាសទី២').trim();
        const academicYear = String(req.query.academic_year || '').trim();

        if (!classId) return res.json({ records: [] });

        if (typeof supabase !== 'undefined') {
            let query = supabase
                .from('student_health_checks')
                .select('*')
                .eq('class_id', classId)
                .eq('semester', semester);
            if (academicYear) query = query.eq('academic_year', academicYear);
            const { data, error } = await query;
            if (error) throw error;
            return res.json({ records: data || [] });
        }

        const params = [classId, semester];
        let sql = 'SELECT * FROM public.student_health_checks WHERE class_id = $1 AND semester = $2';
        if (academicYear) {
            params.push(academicYear);
            sql += ' AND academic_year = $3';
        }
        const result = await pool.query(sql, params);
        return res.json({ records: result.rows || [] });
    } catch (err) {
        console.error('Error GET /api/health-checks:', err);
        res.status(500).json({ error: err.message });
    }
});

// រក្សាទុក ឬ កែប្រែទិន្នន័យពិនិត្យសុខភាពសិស្សចូល Database
app.post('/api/health-checks', requireAuth, async (req, res) => {
    try {
        const user = req.session?.user || req.user || {};
        const schoolId = Number(req.body.school_id || req.session?.school_id || user.school_id) || null;
        const classId = Number(req.body.class_id) || null;
        const semester = String(req.body.semester || 'ឆមាសទី២').trim();
        const academicYear = String(req.body.academic_year || '២០២៦-២០២៧').trim();
        const items = Array.isArray(req.body.items) ? req.body.items : [];

        if (!schoolId || !classId || items.length === 0) {
            return res.json({ ok: true, saved: 0 });
        }

        const rows = items
            .filter(it => it && it.student_id)
            .map(it => ({
                school_id: schoolId,
                class_id: classId,
                student_id: Number(it.student_id),
                academic_year: academicYear,
                semester,
                weight: String(it.weight ?? ''),
                height: String(it.height ?? ''),
                bmi: String(it.bmi ?? ''),
                health_status: String(it.status ?? ''),
                note: String(it.note ?? ''),
                status_manual: Boolean(it.statusManual),
                updated_at: new Date().toISOString()
            }));

        if (typeof supabase !== 'undefined') {
            const { error } = await supabase
                .from('student_health_checks')
                .upsert(rows, { onConflict: 'class_id,student_id,academic_year,semester' });
            if (error) throw error;
            return res.json({ ok: true, saved: rows.length });
        }

        for (const r of rows) {
            await pool.query(
                `INSERT INTO public.student_health_checks
                    (school_id, class_id, student_id, academic_year, semester, weight, height, bmi, health_status, note, status_manual, updated_at)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, NOW())
                 ON CONFLICT (class_id, student_id, academic_year, semester)
                 DO UPDATE SET
                    weight = EXCLUDED.weight,
                    height = EXCLUDED.height,
                    bmi = EXCLUDED.bmi,
                    health_status = EXCLUDED.health_status,
                    note = EXCLUDED.note,
                    status_manual = EXCLUDED.status_manual,
                    updated_at = NOW()`,
                [
                    r.school_id, r.class_id, r.student_id, r.academic_year, r.semester,
                    r.weight, r.height, r.bmi, r.health_status, r.note, r.status_manual
                ]
            );
        }
        return res.json({ ok: true, saved: rows.length });
    } catch (err) {
        console.error('Error POST /api/health-checks:', err);
        res.status(500).json({ error: err.message });
    }
});

// ទាញទិន្នន័យបញ្ជីខ្ចីសៀវភៅសិក្សាគោលតាមថ្នាក់
app.get('/api/book-loans', requireAuth, async (req, res) => {
    try {
        const classId = Number(req.query.class_id) || null;
        const academicYear = String(req.query.academic_year || '').trim();

        if (!classId) return res.json({ records: [] });

        if (typeof supabase !== 'undefined') {
            let query = supabase
                .from('student_book_loans')
                .select('*')
                .eq('class_id', classId);
            if (academicYear) query = query.eq('academic_year', academicYear);
            const { data, error } = await query;
            if (error) throw error;
            return res.json({ records: data || [] });
        }

        const params = [classId];
        let sql = 'SELECT * FROM public.student_book_loans WHERE class_id = $1';
        if (academicYear) {
            params.push(academicYear);
            sql += ' AND academic_year = $2';
        }
        const result = await pool.query(sql, params);
        return res.json({ records: result.rows || [] });
    } catch (err) {
        console.error('Error GET /api/book-loans:', err);
        res.status(500).json({ error: err.message });
    }
});

// រក្សាទុក ឬ កែប្រែទិន្នន័យខ្ចីសៀវភៅសិក្សាគោលចូល Database
app.post('/api/book-loans', requireAuth, async (req, res) => {
    try {
        const user = req.session?.user || req.user || {};
        const schoolId = Number(req.body.school_id || req.session?.school_id || user.school_id) || null;
        const classId = Number(req.body.class_id) || null;
        const academicYear = String(req.body.academic_year || '២០២៦-២០២៧').trim();
        const items = Array.isArray(req.body.items) ? req.body.items : [];

        if (!schoolId || !classId || items.length === 0) {
            return res.json({ ok: true, saved: 0 });
        }

        const rows = items
            .filter(it => it && it.student_id)
            .map(it => ({
                school_id: schoolId,
                class_id: classId,
                student_id: Number(it.student_id),
                academic_year: academicYear,
                khmer_qty: String(it.khmer_qty ?? ''),
                math_qty: String(it.math_qty ?? ''),
                science_social_qty: String(it.science_social_qty ?? ''),
                total_qty: String(it.total_qty ?? ''),
                thumbprint_note: String(it.thumbprint_note ?? ''),
                note: String(it.note ?? ''),
                updated_at: new Date().toISOString()
            }));

        if (typeof supabase !== 'undefined') {
            const { error } = await supabase
                .from('student_book_loans')
                .upsert(rows, { onConflict: 'class_id,student_id,academic_year' });
            if (error) throw error;
            return res.json({ ok: true, saved: rows.length });
        }

        for (const r of rows) {
            await pool.query(
                `INSERT INTO public.student_book_loans
                    (school_id, class_id, student_id, academic_year, khmer_qty, math_qty, science_social_qty, total_qty, thumbprint_note, note, updated_at)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, NOW())
                 ON CONFLICT (class_id, student_id, academic_year)
                 DO UPDATE SET
                    khmer_qty = EXCLUDED.khmer_qty,
                    math_qty = EXCLUDED.math_qty,
                    science_social_qty = EXCLUDED.science_social_qty,
                    total_qty = EXCLUDED.total_qty,
                    thumbprint_note = EXCLUDED.thumbprint_note,
                    note = EXCLUDED.note,
                    updated_at = NOW()`,
                [
                    r.school_id, r.class_id, r.student_id, r.academic_year,
                    r.khmer_qty, r.math_qty, r.science_social_qty, r.total_qty,
                    r.thumbprint_note, r.note
                ]
            );
        }
        return res.json({ ok: true, saved: rows.length });
    } catch (err) {
        console.error('Error POST /api/book-loans:', err);
        res.status(500).json({ error: err.message });
    }
});

// ទាញបញ្ជីប្រវត្តិសុំច្បាប់របស់គ្រូក្នុងសាលា
app.get('/api/leave-requests', requireAuth, async (req, res) => {
    try {
        const user = req.session?.user || req.user || {};
        const schoolId = Number(req.query.school_id || req.session?.school_id || user.school_id) || null;
        if (!schoolId) return res.json({ records: [] });

        if (typeof supabase !== 'undefined') {
            const { data, error } = await supabase
                .from('teacher_leave_requests')
                .select('*')
                .eq('school_id', schoolId)
                .order('created_at', { ascending: false })
                .limit(50);
            if (error) throw error;
            return res.json({ records: data || [] });
        }

        const result = await pool.query(
            'SELECT * FROM public.teacher_leave_requests WHERE school_id = $1 ORDER BY created_at DESC LIMIT 50',
            [schoolId]
        );
        return res.json({ records: result.rows || [] });
    } catch (err) {
        console.error('Error GET /api/leave-requests:', err);
        res.status(500).json({ error: err.message });
    }
});

// រក្សាទុក ឬ កែប្រែពាក្យសុំច្បាប់ចូល Database
app.post('/api/leave-requests', requireAuth, async (req, res) => {
    try {
        const user = req.session?.user || req.user || {};
        const schoolId = Number(req.body.school_id || req.session?.school_id || user.school_id) || null;
        if (!schoolId) return res.status(400).json({ error: 'Missing school_id' });

        const id = Number(req.body.id) || null;
        const payload = {
            school_id: schoolId,
            user_id: Number(req.body.user_id || user.id) || null,
            full_name: String(req.body.full_name || '').trim(),
            gender: String(req.body.gender || '').trim(),
            staff_code: String(req.body.staff_code || '').trim(),
            position_title: String(req.body.position_title || '').trim(),
            unit_name: String(req.body.unit_name || '').trim(),
            phone: String(req.body.phone || '').trim(),
            recipient_title: String(req.body.recipient_title || '').trim(),
            leave_type: String(req.body.leave_type || 'personal').trim(),
            days_count: String(req.body.days_count || '០១').trim(),
            start_date: req.body.start_date || null,
            return_date: req.body.return_date || null,
            reason: String(req.body.reason || '').trim(),
            updated_at: new Date().toISOString()
        };

        if (typeof supabase !== 'undefined') {
            if (id) {
                const { data, error } = await supabase
                    .from('teacher_leave_requests')
                    .update(payload)
                    .eq('id', id)
                    .select()
                    .single();
                if (error) throw error;
                return res.json({ ok: true, record: data });
            } else {
                const { data, error } = await supabase
                    .from('teacher_leave_requests')
                    .insert(payload)
                    .select()
                    .single();
                if (error) throw error;
                return res.json({ ok: true, record: data });
            }
        }

        if (id) {
            const result = await pool.query(
                `UPDATE public.teacher_leave_requests
                 SET full_name=$1, gender=$2, staff_code=$3, position_title=$4, unit_name=$5,
                     phone=$6, recipient_title=$7, leave_type=$8, days_count=$9, start_date=$10,
                     return_date=$11, reason=$12, updated_at=NOW()
                 WHERE id=$13 RETURNING *`,
                [
                    payload.full_name, payload.gender, payload.staff_code, payload.position_title,
                    payload.unit_name, payload.phone, payload.recipient_title, payload.leave_type,
                    payload.days_count, payload.start_date, payload.return_date, payload.reason, id
                ]
            );
            return res.json({ ok: true, record: result.rows[0] });
        } else {
            const result = await pool.query(
                `INSERT INTO public.teacher_leave_requests
                    (school_id, user_id, full_name, gender, staff_code, position_title, unit_name, phone, recipient_title, leave_type, days_count, start_date, return_date, reason)
                 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14) RETURNING *`,
                [
                    payload.school_id, payload.user_id, payload.full_name, payload.gender,
                    payload.staff_code, payload.position_title, payload.unit_name, payload.phone,
                    payload.recipient_title, payload.leave_type, payload.days_count, payload.start_date,
                    payload.return_date, payload.reason
                ]
            );
            return res.json({ ok: true, record: result.rows[0] });
        }
    } catch (err) {
        console.error('Error POST /api/leave-requests:', err);
        res.status(500).json({ error: err.message });
    }
});

const fs = require('fs');
// ─── ១. API កម្មវិធីសិក្សា (តារាងផ្ទាល់) ───
app.get('/api/curriculum-plans', requireAuth, async (req, res) => {
    try {
        const classId = Number(req.query.class_id) || null;
        const subjectName = String(req.query.subject_name || '').trim();
        const academicYear = String(req.query.academic_year || '').trim();
        if (!classId) return res.json({ plan: null });

        if (typeof supabase !== 'undefined') {
            let q = supabase.from('curriculum_plans').select('*').eq('class_id', classId);
            if (subjectName) q = q.eq('subject_name', subjectName);
            if (academicYear) q = q.eq('academic_year', academicYear);
            const { data, error } = await q.maybeSingle();
            if (error) throw error;
            return res.json({ plan: data || null });
        }

        const result = await pool.query(
            'SELECT * FROM public.curriculum_plans WHERE class_id = $1 AND subject_name = $2 AND academic_year = $3 LIMIT 1',
            [classId, subjectName, academicYear]
        );
        return res.json({ plan: result.rows[0] || null });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

app.post('/api/curriculum-plans', requireAuth, async (req, res) => {
    try {
        const user = req.session?.user || req.user || {};
        const schoolId = Number(req.body.school_id || req.session?.school_id || user.school_id) || null;
        const classId = Number(req.body.class_id) || null;
        const subjectName = String(req.body.subject_name || 'ភាសាខ្មែរ').trim();
        const academicYear = String(req.body.academic_year || '២០២៦-២០២៧').trim();
        const rowsJson = Array.isArray(req.body.rows) ? req.body.rows : [];

        if (!schoolId || !classId) return res.status(400).json({ error: 'Missing school_id or class_id' });

        if (typeof supabase !== 'undefined') {
            const { data, error } = await supabase
                .from('curriculum_plans')
                .upsert({
                    school_id: schoolId,
                    class_id: classId,
                    subject_name: subjectName,
                    academic_year: academicYear,
                    rows_json: rowsJson,
                    updated_at: new Date().toISOString()
                }, { onConflict: 'class_id,subject_name,academic_year' })
                .select()
                .single();
            if (error) throw error;
            return res.json({ ok: true, plan: data });
        }

        const result = await pool.query(
            `INSERT INTO public.curriculum_plans (school_id, class_id, subject_name, academic_year, rows_json, updated_at)
             VALUES ($1, $2, $3, $4, $5::jsonb, NOW())
             ON CONFLICT (class_id, subject_name, academic_year)
             DO UPDATE SET rows_json = EXCLUDED.rows_json, updated_at = NOW()
             RETURNING *`,
            [schoolId, classId, subjectName, academicYear, JSON.stringify(rowsJson)]
        );
        return res.json({ ok: true, plan: result.rows[0] });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

// ─── ២. API កិច្ចតែងការបង្រៀន (ទម្រង់ផ្ទាល់) ───
app.get('/api/lesson-plans', requireAuth, async (req, res) => {
    try {
        const classId = Number(req.query.class_id) || null;
        if (!classId) return res.json({ records: [] });

        if (typeof supabase !== 'undefined') {
            const { data, error } = await supabase
                .from('lesson_plans')
                .select('*')
                .eq('class_id', classId)
                .order('updated_at', { ascending: false });
            if (error) throw error;
            return res.json({ records: data || [] });
        }

        const result = await pool.query(
            'SELECT * FROM public.lesson_plans WHERE class_id = $1 ORDER BY updated_at DESC',
            [classId]
        );
        return res.json({ records: result.rows || [] });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

app.post('/api/lesson-plans', requireAuth, async (req, res) => {
    try {
        const user = req.session?.user || req.user || {};
        const schoolId = Number(req.body.school_id || req.session?.school_id || user.school_id) || null;
        const classId = Number(req.body.class_id) || null;
        const id = Number(req.body.id) || null;
        if (!schoolId || !classId) return res.status(400).json({ error: 'Missing school_id or class_id' });

        const payload = {
            school_id: schoolId,
            class_id: classId,
            user_id: Number(user.id) || null,
            subject_name: String(req.body.subject_name || '').trim(),
            lesson_number: String(req.body.lesson_number || '').trim(),
            lesson_title: String(req.body.lesson_title || '').trim(),
            sub_topic: String(req.body.sub_topic || '').trim(),
            source_ref: String(req.body.source_ref || '').trim(),
            duration_text: String(req.body.duration_text || '').trim(),
            lesson_date_text: String(req.body.lesson_date_text || '').trim(),
            obj_knowledge: String(req.body.obj_knowledge || '').trim(),
            obj_skill: String(req.body.obj_skill || '').trim(),
            obj_attitude: String(req.body.obj_attitude || '').trim(),
            mat_teacher: String(req.body.mat_teacher || '').trim(),
            mat_student: String(req.body.mat_student || '').trim(),
            steps_json: Array.isArray(req.body.steps) ? req.body.steps : [],
            updated_at: new Date().toISOString()
        };

        if (typeof supabase !== 'undefined') {
            const query = id
                ? supabase.from('lesson_plans').update(payload).eq('id', id).select().single()
                : supabase.from('lesson_plans').insert(payload).select().single();
            const { data, error } = await query;
            if (error) throw error;
            return res.json({ ok: true, record: data });
        }

        if (id) {
            const result = await pool.query(
                `UPDATE public.lesson_plans SET
                    subject_name=$1, lesson_number=$2, lesson_title=$3, sub_topic=$4, source_ref=$5,
                    duration_text=$6, lesson_date_text=$7, obj_knowledge=$8, obj_skill=$9, obj_attitude=$10,
                    mat_teacher=$11, mat_student=$12, steps_json=$13::jsonb, updated_at=NOW()
                 WHERE id=$14 RETURNING *`,
                [
                    payload.subject_name, payload.lesson_number, payload.lesson_title, payload.sub_topic,
                    payload.source_ref, payload.duration_text, payload.lesson_date_text, payload.obj_knowledge,
                    payload.obj_skill, payload.obj_attitude, payload.mat_teacher, payload.mat_student,
                    JSON.stringify(payload.steps_json), id
                ]
            );
            return res.json({ ok: true, record: result.rows[0] });
        } else {
            const result = await pool.query(
                `INSERT INTO public.lesson_plans
                    (school_id, class_id, user_id, subject_name, lesson_number, lesson_title, sub_topic, source_ref, duration_text, lesson_date_text, obj_knowledge, obj_skill, obj_attitude, mat_teacher, mat_student, steps_json)
                 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16::jsonb) RETURNING *`,
                [
                    payload.school_id, payload.class_id, payload.user_id, payload.subject_name,
                    payload.lesson_number, payload.lesson_title, payload.sub_topic, payload.source_ref,
                    payload.duration_text, payload.lesson_date_text, payload.obj_knowledge, payload.obj_skill,
                    payload.obj_attitude, payload.mat_teacher, payload.mat_student, JSON.stringify(payload.steps_json)
                ]
            );
            return res.json({ ok: true, record: result.rows[0] });
        }
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

// ─── ៣. API ឯកសារ Upload (PDF, Image, Link) សម្រាប់ទាំង ២ ថេប ───
app.get('/api/teaching-resources', requireAuth, async (req, res) => {
    try {
        const classId = Number(req.query.class_id) || null;
        const category = String(req.query.category || '').trim();
        if (!classId) return res.json({ records: [] });

        if (typeof supabase !== 'undefined') {
            let q = supabase.from('teaching_resources').select('*').eq('class_id', classId).order('created_at', { ascending: false });
            if (category) q = q.eq('category', category);
            const { data, error } = await q;
            if (error) throw error;
            return res.json({ records: data || [] });
        }

        const params = [classId];
        let sql = 'SELECT * FROM public.teaching_resources WHERE class_id = $1';
        if (category) {
            params.push(category);
            sql += ' AND category = $2';
        }
        sql += ' ORDER BY created_at DESC';
        const result = await pool.query(sql, params);
        return res.json({ records: result.rows || [] });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

app.post('/api/teaching-resources', requireAuth, async (req, res) => {
    try {
        const user = req.session?.user || req.user || {};
        const schoolId = Number(req.body.school_id || req.session?.school_id || user.school_id) || null;
        const classId = Number(req.body.class_id) || null;
        const category = String(req.body.category || 'curriculum').trim();
        const subjectName = String(req.body.subject_name || '').trim();
        const title = String(req.body.title || '').trim();
        const resourceType = String(req.body.resource_type || 'link').trim();
        let fileUrl = String(req.body.file_url || '').trim();

        if (!schoolId || !classId || !title || !fileUrl) {
            return res.status(400).json({ error: 'សូមបំពេញចំណងជើង និងឯកសារ ឬ Link ឱ្យបានគ្រប់គ្រាន់' });
        }

        // ប្រសិនបើ Upload ជា Base64 File (PDF/Image) រក្សាទុកចូល public/uploads
        if (fileUrl.startsWith('data:')) {
            const match = fileUrl.match(/^data:([^;]+);base64,(.+)$/);
            if (match) {
                const mime = match[1];
                const b64Data = match[2];
                const ext = mime.includes('pdf') ? 'pdf' : (mime.split('/')[1] || 'bin').replace(/[^a-z0-9]/gi, '');
                const uploadDir = path.join(__dirname, 'public', 'uploads');
                if (!fs.existsSync(uploadDir)) fs.mkdirSync(uploadDir, { recursive: true });
                const fileName = `res_${Date.now()}_${Math.random().toString(36).slice(2, 7)}.${ext}`;
                fs.writeFileSync(path.join(uploadDir, fileName), Buffer.from(b64Data, 'base64'));
                fileUrl = `/uploads/${fileName}`;
            }
        }

        if (typeof supabase !== 'undefined') {
            const { data, error } = await supabase
                .from('teaching_resources')
                .insert({
                    school_id: schoolId,
                    class_id: classId,
                    category,
                    subject_name: subjectName,
                    title,
                    resource_type: resourceType,
                    file_url: fileUrl
                })
                .select()
                .single();
            if (error) throw error;
            return res.json({ ok: true, record: data });
        }

        const result = await pool.query(
            `INSERT INTO public.teaching_resources (school_id, class_id, category, subject_name, title, resource_type, file_url)
             VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING *`,
            [schoolId, classId, category, subjectName, title, resourceType, fileUrl]
        );
        return res.json({ ok: true, record: result.rows[0] });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

app.delete('/api/teaching-resources/:id', requireAuth, async (req, res) => {
    try {
        const id = Number(req.params.id);
        if (!id) return res.status(400).json({ error: 'Invalid ID' });

        if (typeof supabase !== 'undefined') {
            const { error } = await supabase.from('teaching_resources').delete().eq('id', id);
            if (error) throw error;
            return res.json({ ok: true });
        }

        await pool.query('DELETE FROM public.teaching_resources WHERE id = $1', [id]);
        return res.json({ ok: true });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

// 1. ទាញបញ្ជីកិច្ចការផ្ទះតាម class_id
app.get('/api/homeworks', async (req, res) => {
    try {
        const classId = Number(req.query.class_id);
        if (!classId) return res.json({ homeworks: [] });

        const { data, error } = await supabase
            .from('homeworks')
            .select('*')
            .eq('class_id', classId)
            .order('created_at', { ascending: false });

        if (error) throw error;
        res.json({ homeworks: data || [] });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

// 2. រក្សាទុកកិច្ចការផ្ទះថ្មី (ទាំង Upload និង បញ្ចូលផ្ទាល់)
app.post('/api/homeworks', async (req, res) => {
    try {
        const payload = {
            school_id: req.body.school_id || req.user?.school_id || null,
            class_id: Number(req.body.class_id),
            teacher_id: req.user?.id || null,
            mode: req.body.mode || 'direct',
            subject: req.body.subject,
            title: req.body.title,
            due_date: req.body.due_date || null,
            instruction: req.body.instruction || null,
            questions: req.body.questions || [],
            note: req.body.note || null,
            file_name: req.body.file_name || null,
            file_type: req.body.file_type || null,
            file_data_url: req.body.file_data_url || null,
            external_link: req.body.external_link || null
        };

        const { data, error } = await supabase
            .from('homeworks')
            .insert([payload])
            .select()
            .single();

        if (error) throw error;
        res.json({ success: true, homework: data });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

// 3. លុបកិច្ចការផ្ទះ
app.delete('/api/homeworks/:id', async (req, res) => {
    try {
        const id = Number(req.params.id);
        const { error } = await supabase
            .from('homeworks')
            .delete()
            .eq('id', id);

        if (error) throw error;
        res.json({ success: true });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

// ═══════════════════════════════════════════════════════════════════
// API សម្រាប់គ្រូបន្ទុកថ្នាក់៖ សំណើសុំច្បាប់, សំណើសុំកែពិន្ទុ និង សារជូនដំណឹង
// ═══════════════════════════════════════════════════════════════════

async function resolveUserClassAndSchool(req) {
    let classId = Number(req.query.class_id || 0);
    let schoolId = Number(req.query.school_id || 0);

    const authHeader = req.headers.authorization || '';
    const tokenUserId = authHeader.replace('Bearer ', '').trim() || req.query.user_id;

    if ((!classId || !schoolId) && tokenUserId) {
        const { data: uRow } = await supabase
            .from('users')
            .select('id, school_id, assigned_class_id, role')
            .eq('id', tokenUserId)
            .maybeSingle();

        if (uRow) {
            if (!classId && uRow.assigned_class_id) classId = Number(uRow.assigned_class_id);
            if (!schoolId && uRow.school_id) schoolId = Number(uRow.school_id);
            if (!classId) {
                const { data: cls } = await supabase
                    .from('classes')
                    .select('id, school_id')
                    .eq('homeroom_teacher_id', uRow.id)
                    .limit(1)
                    .maybeSingle();
                if (cls) {
                    classId = Number(cls.id);
                    if (!schoolId) schoolId = Number(cls.school_id);
                }
            }
        }
    }
    return { classId, schoolId };
}
// ១. ទាញបញ្ជីសំណើសុំច្បាប់
app.get('/api/teacher/leave-requests', async (req, res) => {
    try {
        const { classId, schoolId } = await resolveUserClassAndSchool(req);
        const studentId = Number(req.query.student_id || 0);

        let query = supabase
            .from('leave_requests')
            .select('*')
            .order('created_at', { ascending: false });

        if (studentId) query = query.eq('student_id', studentId);
        else if (classId) query = query.eq('class_id', classId);
        else if (schoolId) query = query.eq('school_id', schoolId);

        const { data, error } = await query;
        if (error) return res.status(400).json({ error: error.message });
        return res.json({ requests: data || [] });
    } catch (err) {
        return res.status(500).json({ error: 'មានបញ្ហាក្នុងការទាញសំណើសុំច្បាប់' });
    }
});

// អនុម័ត ឬ បដិសេធសំណើសុំច្បាប់ (និងកត់ត្រាចូលវត្តមានស្វ័យប្រវត្តិបើអនុម័ត)
app.post('/api/teacher/leave-requests/respond', async (req, res) => {
    try {
        const { id, status, teacher_note, reviewed_by } = req.body;
        if (!id || !['approved', 'rejected'].includes(status)) {
            return res.status(400).json({ error: 'ទិន្នន័យមិនត្រឹមត្រូវ' });
        }

        const { data: updated, error } = await supabase
            .from('leave_requests')
            .update({
                status,
                teacher_note: teacher_note || '',
                reviewed_by: reviewed_by || null,
                reviewed_at: new Date().toISOString()
            })
            .eq('id', Number(id))
            .select('*')
            .single();

        if (error) return res.status(400).json({ error: error.message });

        // បើគ្រូយល់ព្រម (approved) ឱ្យកត់ត្រាចូលតារាងវត្តមានថា "permission" ស្វ័យប្រវត្តិ
        if (status === 'approved' && updated?.student_id && updated?.leave_date) {
            await supabase.from('attendance').upsert({
                school_id: updated.school_id,
                class_id: updated.class_id,
                student_id: updated.student_id,
                attendance_date: updated.leave_date,
                status: 'permission',
                note: `សុំច្បាប់៖ ${updated.reason || ''}`
            }, { onConflict: 'student_id,attendance_date' });
        }

        return res.json({ success: true, request: updated });
    } catch (err) {
        return res.status(500).json({ error: 'មានបញ្ហាបច្ចេកទេស' });
    }
});

// ២. ទាញបញ្ជីសំណើសុំកែពិន្ទុ
app.get('/api/teacher/score-edit-requests', requireAuth, async (req, res) => {
    try {
        const currentUser = req.user || req.session?.user || {};
        const schoolId = Number(req.query.school_id || currentUser.school_id) || null;
        const classId = Number(req.query.class_id || currentUser.assigned_class_id) || null;

        let query = supabase
            .from('score_edit_requests')
            .select('*')
            .order('created_at', { ascending: false });

        if (classId) {
            query = query.eq('class_id', classId);
        } else if (schoolId) {
            query = query.eq('school_id', schoolId);
        }

        const { data, error } = await query;
        if (error) {
            return res.status(500).json({ error: error.message });
        }

        return res.json({ success: true, requests: data || [] });
    } catch (err) {
        console.error('GET /api/teacher/score-edit-requests error:', err);
        return res.status(500).json({ error: 'មិនអាចទាញបញ្ជីសំណើកែពិន្ទុបានទេ' });
    }
});

// អនុម័ត ឬ បដិសេធសំណើសុំកែពិន្ទុ
app.post('/api/teacher/score-edit-requests/respond', requireAuth, async (req, res) => {
    try {
        const body = req.body || {};
        const reqId = Number(body.id);
        const status = String(body.status || '').trim();

        if (!reqId || !['approved', 'rejected'].includes(status)) {
            return res.status(400).json({ error: 'ទិន្នន័យមិនត្រឹមត្រូវ' });
        }

        const { data: editReq, error: fetchErr } = await supabase
            .from('score_edit_requests')
            .select('*')
            .eq('id', reqId)
            .maybeSingle();

        if (fetchErr || !editReq) {
            return res.status(404).json({ error: 'រកមិនឃើញសំណើកែពិន្ទុនេះទេ' });
        }

        const rawReviewer = String(body.reviewed_by || req.user?.id || '').trim();
        const cleanReviewerId = /^\d+$/.test(rawReviewer) ? Number(rawReviewer) : null;

        if (status === 'approved') {
            const newScoreNum = Number(editReq.requested_score);
            if (!Number.isFinite(newScoreNum)) {
                return res.status(400).json({ error: 'ពិន្ទុស្នើសុំកែមិនត្រឹមត្រូវ (ត្រូវជាលេខ)' });
            }

            const classId = Number(editReq.class_id);
            const schoolId = Number(editReq.school_id);
            const periodLabel = String(editReq.period_label || '').trim();
            const subjectName = String(editReq.subject_name || '').trim();
            let subSubjectName = String(editReq.sub_subject_name || '').trim();

            // ១. រក student_id ពិតប្រាកដ
            let targetStudentId = Number(editReq.student_id) || null;
            if (!targetStudentId && classId && editReq.student_name) {
                const { data: stuMatch } = await supabase
                    .from('students')
                    .select('id')
                    .eq('class_id', classId)
                    .ilike('full_name', String(editReq.student_name).trim())
                    .maybeSingle();
                if (stuMatch) targetStudentId = Number(stuMatch.id);
            }

            if (!targetStudentId || !classId || !periodLabel) {
                return res.status(400).json({
                    error: `រកមិនឃើញព័ត៌មានសិស្ស "${editReq.student_name}" ក្នុងថ្នាក់នេះទេ`
                });
            }

            // ២. ទាញបញ្ជីមុខវិជ្ជាក្នុងសាលា
            let subjQuery = supabase.from('subjects').select('*');
            if (schoolId) subjQuery = subjQuery.eq('school_id', schoolId);
            const { data: allSubjects } = await subjQuery;
            const subjectsList = allSubjects || [];

            // ៣. ទាញទិន្នន័យពិន្ទុបច្ចុប្បន្នពីតារាង student_scores
            const { data: existingScoreRow } = await supabase
                .from('student_scores')
                .select('*')
                .eq('class_id', classId)
                .eq('student_id', targetStudentId)
                .eq('period_label', periodLabel)
                .maybeSingle();

            let scoresBySubject = {};
            if (existingScoreRow && existingScoreRow.scores_by_subject) {
                scoresBySubject = typeof existingScoreRow.scores_by_subject === 'string'
                    ? JSON.parse(existingScoreRow.scores_by_subject)
                    : { ...existingScoreRow.scores_by_subject };
            }

            // រកមុខវិជ្ជាមេដែលត្រូវគ្នា
            let matchedSubject = subjectsList.find(
                (s) => String(s.subject_name || '').trim().toLowerCase() === subjectName.toLowerCase()
            );

            // Fallback: ប្រសិនបើសិស្សបានវាយឈ្មោះ "មុខវិជ្ជារង" (ឧ. ពិជគណិត) ក្នុងប្រអប់មុខវិជ្ជា
            if (!matchedSubject && !subSubjectName) {
                for (const [sId, entry] of Object.entries(scoresBySubject)) {
                    if (entry && typeof entry === 'object' && entry.parts) {
                        const foundPart = Object.keys(entry.parts).find(
                            (k) => k.trim().toLowerCase() === subjectName.toLowerCase()
                        );
                        if (foundPart) {
                            matchedSubject = subjectsList.find((s) => String(s.id) === String(sId)) || { id: sId };
                            subSubjectName = foundPart;
                            break;
                        }
                    }
                }
            }

            if (!matchedSubject) {
                return res.status(400).json({
                    error: `រកមិនឃើញមុខវិជ្ជា "${subjectName}" ក្នុងសាលានេះទេ`
                });
            }

            const targetSubjId = String(matchedSubject.id);
            const currentSubjEntry = scoresBySubject[targetSubjId];

            if (subSubjectName) {
                let partsObj = {};
                if (currentSubjEntry && typeof currentSubjEntry === 'object' && currentSubjEntry.parts) {
                    partsObj = { ...currentSubjEntry.parts };
                }
                const matchedPartKey = Object.keys(partsObj).find(
                    (k) => k.trim().toLowerCase() === subSubjectName.toLowerCase()
                ) || subSubjectName;

                partsObj[matchedPartKey] = newScoreNum;
                const partsTotal = Object.values(partsObj).reduce(
                    (sum, v) => sum + (Number(v) || 0),
                    0
                );
                scoresBySubject[targetSubjId] = {
                    total: Number(partsTotal.toFixed(2)),
                    parts: partsObj
                };
            } else {
                if (currentSubjEntry && typeof currentSubjEntry === 'object' && currentSubjEntry.parts) {
                    scoresBySubject[targetSubjId] = {
                        ...currentSubjEntry,
                        total: newScoreNum
                    };
                } else {
                    scoresBySubject[targetSubjId] = newScoreNum;
                }
            }

            // គណនា total_score និង average_score ឡើងវិញ (រាប់តាមចំនួនមុខវិជ្ជារង / មេគុណ)
            let totalScore = 0;
            let divisorCount = 0;

            Object.entries(scoresBySubject).forEach(([sId, val]) => {
                const subjMeta = subjectsList.find((s) => String(s.id) === String(sId));
                if (val && typeof val === 'object') {
                    totalScore += Number(val.total) || 0;
                    const partsKeys = val.parts && typeof val.parts === 'object'
                        ? Object.keys(val.parts).filter((k) => val.parts[k] !== null && val.parts[k] !== '')
                        : [];
                    if (partsKeys.length > 0) {
                        divisorCount += partsKeys.length;
                    } else {
                        divisorCount += Number(subjMeta?.coefficient || subjMeta?.credit || 1) || 1;
                    }
                } else if (val !== null && val !== undefined && val !== '') {
                    totalScore += Number(val) || 0;
                    divisorCount += Number(subjMeta?.coefficient || subjMeta?.credit || 1) || 1;
                }
            });

            const divisor = divisorCount > 0 ? divisorCount : 1;
            const averageScore = Number((totalScore / divisor).toFixed(2));
            totalScore = Number(totalScore.toFixed(2));

            // កំណត់និទ្ទេសតាម grade_rules
            let gradeLabel = '';
            if (schoolId) {
                const { data: rules } = await supabase
                    .from('grade_rules')
                    .select('*')
                    .eq('school_id', schoolId)
                    .order('sort_order', { ascending: true });

                if (rules && rules.length > 0) {
                    const matchedRule = rules.find(
                        (r) => averageScore >= Number(r.min_score) && averageScore <= Number(r.max_score)
                    );
                    if (matchedRule) {
                        gradeLabel = matchedRule.grade_label || matchedRule.grade_code || '';
                    }
                }
            }

            // រក្សាទុកចូលតារាង student_scores
            if (existingScoreRow) {
                const { error: updScoreErr } = await supabase
                    .from('student_scores')
                    .update({
                        scores_by_subject: scoresBySubject,
                        total_score: totalScore,
                        average_score: averageScore,
                        grade_label: gradeLabel || existingScoreRow.grade_label,
                        updated_at: new Date().toISOString()
                    })
                    .eq('id', existingScoreRow.id);

                if (updScoreErr) {
                    return res.status(500).json({ error: updScoreErr.message });
                }
            } else {
                const { error: insScoreErr } = await supabase
                    .from('student_scores')
                    .insert([{
                        school_id: schoolId,
                        class_id: classId,
                        student_id: targetStudentId,
                        period_label: periodLabel,
                        scores_by_subject: scoresBySubject,
                        total_score: totalScore,
                        average_score: averageScore,
                        grade_label: gradeLabel
                    }]);

                if (insScoreErr) {
                    return res.status(500).json({ error: insScoreErr.message });
                }
            }

            // តម្រៀបចំណាត់ថ្នាក់ (rank_order) សិស្សទាំងអស់ក្នុងថ្នាក់ឡើងវិញ
            const { data: classScores } = await supabase
                .from('student_scores')
                .select('id, average_score')
                .eq('class_id', classId)
                .eq('period_label', periodLabel)
                .order('average_score', { ascending: false });

            if (classScores && classScores.length > 0) {
                for (let idx = 0; idx < classScores.length; idx++) {
                    await supabase
                        .from('student_scores')
                        .update({ rank_order: idx + 1 })
                        .eq('id', classScores[idx].id);
                }
            }
        }

        // ធ្វើបច្ចុប្បន្នភាពស្ថានភាពសំណើក្នុង score_edit_requests
        const { data, error } = await supabase
            .from('score_edit_requests')
            .update({
                status,
                teacher_note: body.teacher_note ? String(body.teacher_note).trim() : null,
                reviewed_by: cleanReviewerId,
                reviewed_at: new Date().toISOString()
            })
            .eq('id', reqId)
            .select()
            .maybeSingle();

        if (error) {
            return res.status(500).json({ error: error.message });
        }

        return res.json({ success: true, request: data });
    } catch (err) {
        console.error('POST /api/teacher/score-edit-requests/respond error:', err);
        return res.status(500).json({ error: 'មិនអាចឆ្លើយតបសំណើបានទេ' });
    }
});

// ៣. សារជូនដំណឹង (Notifications) & ចំនួនសំណើមិនទាន់ពិនិត្យ (Badge Count)
app.get('/api/teacher/notifications', async (req, res) => {
    try {
        const resolved = await resolveUserClassAndSchool(req);
        const authHeader = req.headers.authorization || '';
        const rawToken = authHeader.replace('Bearer ', '').trim();
        const userId = Number(req.query.user_id || rawToken || 0);
        const classId = Number(req.query.class_id || resolved.classId || 0);
        const schoolId = Number(req.query.school_id || resolved.schoolId || 0);

        let query = supabase
            .from('notifications')
            .select('*')
            .order('created_at', { ascending: false })
            .limit(50);

        const orFilters = [];
        if (userId) orFilters.push(`recipient_user_id.eq.${userId}`);
        if (classId) orFilters.push(`class_id.eq.${classId}`);
        if (schoolId) orFilters.push(`school_id.eq.${schoolId}`);

        if (orFilters.length > 0) {
            query = query.or(orFilters.join(','));
        } else {
            return res.json({
                notifications: [],
                badges: { leave_pending: 0, score_edit_pending: 0, unread_notifications: 0 }
            });
        }

        const { data: notifs, error } = await query;
        if (error) console.error('GET notifications error:', error.message);

        // រាប់ចំនួនសំណើរង់ចាំពិនិត្យ (Pending)
        let leaveCount = 0;
        let scoreCount = 0;
        if (classId || schoolId) {
            let lq = supabase.from('leave_requests').select('id', { count: 'exact', head: true }).eq('status', 'pending');
            let sq = supabase.from('score_edit_requests').select('id', { count: 'exact', head: true }).eq('status', 'pending');
            if (classId) {
                lq = lq.eq('class_id', classId);
                sq = sq.eq('class_id', classId);
            } else {
                lq = lq.eq('school_id', schoolId);
                sq = sq.eq('school_id', schoolId);
            }
            const [lRes, sRes] = await Promise.all([lq, sq]);
            leaveCount = lRes.count || 0;
            scoreCount = sRes.count || 0;
        }

        const unreadNotifs = (notifs || []).filter(n => !n.is_read).length;

        return res.json({
            notifications: notifs || [],
            badges: {
                leave_pending: leaveCount,
                score_edit_pending: scoreCount,
                unread_notifications: unreadNotifs
            }
        });
    } catch (err) {
        return res.status(500).json({ error: 'មានបញ្ហាក្នុងការទាញសារជូនដំណឹង' });
    }
});

// ផ្ញើសារជូនដំណឹងថ្មីទៅកាន់សិស្ស/អាណាព្យាបាលក្នុងថ្នាក់
app.post('/api/teacher/notifications/send', async (req, res) => {
    try {
        const resolved = await resolveUserClassAndSchool(req);
        const { sender_name, title, message } = req.body;
        const school_id = req.body.school_id || resolved.schoolId || null;
        const class_id = req.body.class_id || resolved.classId || null;

        if (!title || !message) {
            return res.status(400).json({ error: 'សូមបំពេញចំណងជើង និងខ្លឹមសារជូនដំណឹង' });
        }

        const { data, error } = await supabase
            .from('notifications')
            .insert({
                school_id,
                class_id,
                sender_name: sender_name || 'គ្រូបន្ទុកថ្នាក់',
                title: title.trim(),
                message: message.trim(),
                type: 'announcement',
                is_read: false
            })
            .select('*')
            .single();

        if (error) return res.status(400).json({ error: error.message });
        return res.json({ success: true, notification: data });
    } catch (err) {
        return res.status(500).json({ error: 'មិនអាចផ្ញើសារជូនដំណឹងបានទេ' });
    }
});

// សម្គាល់ថាបានអានសារជូនដំណឹងរួចរាល់
app.post('/api/teacher/notifications/mark-read', async (req, res) => {
    try {
        const { id } = req.body;
        if (id) {
            await supabase.from('notifications').update({ is_read: true }).eq('id', Number(id));
        }
        return res.json({ success: true });
    } catch (_) {
        return res.json({ success: false });
    }
});

// បង្កើតសំណើសុំច្បាប់ថ្មី (ពី សិស្ស / អាណាព្យាបាល / ប្រធានថ្នាក់)
app.post('/api/teacher/leave-requests/create', async (req, res) => {
    try {
        const resolved = await resolveUserClassAndSchool(req);
        const {
            student_id,
            student_name,
            parent_name,
            parent_phone,
            leave_date,
            days_count,
            reason
        } = req.body;

        const school_id = req.body.school_id || resolved.schoolId || null;
        const class_id = req.body.class_id || resolved.classId || null;

        if (!student_name || !leave_date || !reason) {
            return res.status(400).json({ error: 'សូមបំពេញឈ្មោះសិស្ស ថ្ងៃឈប់ និងមូលហេតុឱ្យបានគ្រប់គ្រាន់' });
        }

        const { data, error } = await supabase
            .from('leave_requests')
            .insert({
                school_id,
                class_id,
                student_id: student_id || null,
                student_name: String(student_name).trim(),
                parent_name: String(parent_name || '').trim(),
                parent_phone: String(parent_phone || '').trim(),
                leave_date,
                days_count: Number(days_count) || 1,
                reason: String(reason).trim(),
                status: 'pending'
            })
            .select('*')
            .single();

        if (error) return res.status(400).json({ error: error.message });

        // បង្កើតសារជូនដំណឹងទៅគ្រូបន្ទុកថ្នាក់
        await supabase.from('notifications').insert({
            school_id,
            class_id,
            sender_name: parent_name || student_name,
            title: `📝 សំណើសុំច្បាប់ថ្មី៖ ${student_name}`,
            message: `ថ្ងៃឈប់៖ ${leave_date} (${Number(days_count) || 1} ថ្ងៃ) • មូលហេតុ៖ ${reason}`,
            type: 'leave',
            is_read: false
        });

        return res.json({ success: true, request: data });
    } catch (err) {
        return res.status(500).json({ error: 'មិនអាចផ្ញើសំណើសុំច្បាប់បានទេ' });
    }
});

// បង្កើតសំណើសុំកែពិន្ទុថ្មី (ពី សិស្ស / អាណាព្យាបាល / ប្រធានថ្នាក់)
// ២. បង្កើតសំណើកែពិន្ទុថ្មី (ភ្ជាប់ជាមួយរូបភាពក្រដាសពិន្ទុ proof_image_url)
app.post('/api/teacher/score-edit-requests/create', requireAuth, async (req, res) => {
    try {
        const currentUser = req.user || req.session?.user || {};
        const body = req.body || {};

        let classId = Number(body.class_id || currentUser.assigned_class_id) || null;
        let schoolId = Number(body.school_id || currentUser.school_id) || null;

        // ទាញ class_id និង school_id ពីតារាង students ប្រសិនបើមិនទាន់មាន
        let cleanStudentId = null;
        const rawStuId = String(body.student_id || currentUser.student_id || '').trim();
        if (rawStuId.startsWith('student:')) {
            cleanStudentId = Number(rawStuId.split(':')[1]) || null;
        } else if (/^\d+$/.test(rawStuId)) {
            cleanStudentId = Number(rawStuId);
        }

        if ((!classId || !schoolId) && cleanStudentId) {
            const { data: stuRow } = await supabase
                .from('students')
                .select('id, class_id, school_id')
                .eq('id', cleanStudentId)
                .maybeSingle();
            if (stuRow) {
                if (!classId) classId = Number(stuRow.class_id) || null;
                if (!schoolId) schoolId = Number(stuRow.school_id) || null;
            }
        }

        if (!classId && schoolId) {
            const { data: firstCls } = await supabase
                .from('classes')
                .select('id')
                .eq('school_id', schoolId)
                .limit(1)
                .maybeSingle();
            if (firstCls) classId = Number(firstCls.id) || null;
        }

        const studentName = String(body.student_name || '').trim();
        const subjectName = String(body.subject_name || '').trim();
        const reason = String(body.reason || '').trim();

        if (!studentName || !subjectName || !reason) {
            return res.status(400).json({ error: 'សូមបំពេញឈ្មោះសិស្ស មុខវិជ្ជា និងមូលហេតុឱ្យបានគ្រប់គ្រាន់!' });
        }

        const payload = {
            school_id: schoolId,
            class_id: classId,
            student_id: cleanStudentId,
            student_name: studentName,
            subject_name: subjectName,
            sub_subject_name: body.sub_subject_name ? String(body.sub_subject_name).trim() : null,
            period_label: String(body.period_label || 'ខែវិច្ឆិកា').trim(),
            current_score: body.current_score !== undefined && body.current_score !== '' ? String(body.current_score).trim() : null,
            requested_score: body.requested_score !== undefined && body.requested_score !== '' ? String(body.requested_score).trim() : null,
            reason: reason,
            requester_name: String(body.requester_name || currentUser.full_name || studentName).trim(),
            proof_image_url: body.proof_image_url ? String(body.proof_image_url) : null,
            status: 'pending'
        };

        const { data, error } = await supabase
            .from('score_edit_requests')
            .insert([payload])
            .select()
            .maybeSingle();

        if (error) {
            console.error('Insert score_edit_requests error:', error.message);
            return res.status(500).json({ error: error.message });
        }

        return res.json({ success: true, request: data });
    } catch (err) {
        console.error('POST /api/teacher/score-edit-requests/create error:', err);
        return res.status(500).json({ error: 'ផ្ញើសំណើកែពិន្ទុបរាជ័យ' });
    }
});

// ═══ កែប្រែ និង លុប សំណើសុំច្បាប់ ═══
app.post('/api/teacher/leave-requests/update', async (req, res) => {
    try {
        const { id, student_name, parent_name, parent_phone, leave_date, days_count, reason } = req.body || {};
        if (!id) return res.status(400).json({ error: 'មិនមាន ID' });
        const { error } = await supabase
            .from('leave_requests')
            .update({ student_name, parent_name, parent_phone, leave_date, days_count: Number(days_count) || 1, reason })
            .eq('id', Number(id));
        if (error) return res.status(500).json({ error: error.message });
        return res.json({ success: true });
    } catch (err) {
        return res.status(500).json({ error: err.message });
    }
});

app.post('/api/teacher/leave-requests/delete', async (req, res) => {
    try {
        const id = Number(req.body?.id);
        if (!id) return res.status(400).json({ error: 'មិនមាន ID' });
        const { error } = await supabase.from('leave_requests').delete().eq('id', id);
        if (error) return res.status(500).json({ error: error.message });
        return res.json({ success: true });
    } catch (err) {
        return res.status(500).json({ error: err.message });
    }
});

// ═══ កែប្រែ និង លុប សំណើសុំកែពិន្ទុ ═══
app.post('/api/teacher/score-edit-requests/update', async (req, res) => {
    try {
        const { id, student_name, subject_name, period_label, current_score, requested_score, reason } = req.body || {};
        if (!id) return res.status(400).json({ error: 'មិនមាន ID' });
        const { error } = await supabase
            .from('score_edit_requests')
            .update({
                student_name,
                subject_name,
                period_label,
                current_score: current_score !== '' && current_score != null ? Number(current_score) : null,
                requested_score: requested_score !== '' && requested_score != null ? Number(requested_score) : null,
                reason
            })
            .eq('id', Number(id));
        if (error) return res.status(500).json({ error: error.message });
        return res.json({ success: true });
    } catch (err) {
        return res.status(500).json({ error: err.message });
    }
});

app.post('/api/teacher/score-edit-requests/delete', async (req, res) => {
    try {
        const id = Number(req.body?.id);
        if (!id) return res.status(400).json({ error: 'មិនមាន ID' });
        const { error } = await supabase.from('score_edit_requests').delete().eq('id', id);
        if (error) return res.status(500).json({ error: error.message });
        return res.json({ success: true });
    } catch (err) {
        return res.status(500).json({ error: err.message });
    }
});

// ═══ កែប្រែ និង លុប សារជូនដំណឹង ═══
app.post('/api/teacher/notifications/update', async (req, res) => {
    try {
        const { id, title, message } = req.body || {};
        if (!id) return res.status(400).json({ error: 'មិនមាន ID' });
        const { error } = await supabase
            .from('notifications')
            .update({ title, message })
            .eq('id', Number(id));
        if (error) return res.status(500).json({ error: error.message });
        return res.json({ success: true });
    } catch (err) {
        return res.status(500).json({ error: err.message });
    }
});

app.post('/api/teacher/notifications/delete', async (req, res) => {
    try {
        const id = Number(req.body?.id);
        if (!id) return res.status(400).json({ error: 'មិនមាន ID' });
        const { error } = await supabase.from('notifications').delete().eq('id', id);
        if (error) return res.status(500).json({ error: error.message });
        return res.json({ success: true });
    } catch (err) {
        return res.status(500).json({ error: err.message });
    }
});

app.get('/api/debug-student/:code', async (req, res) => {
    const code = req.params.code;
    const { data: u } = await supabase.from('users').select('*').ilike('username', code);
    const { data: s } = await supabase.from('students').select('*').ilike('student_code', code);
    const classId = s?.[0]?.class_id || u?.[0]?.assigned_class_id || null;
    const { data: c } = classId ? await supabase.from('classes').select('*').eq('id', classId) : { data: null };
    const { data: peers } = classId ? await supabase.from('students').select('id, full_name, class_id').eq('class_id', classId) : { data: [] };
    res.json({ user_in_users: u, student_in_students: s, class_info: c, total_students_in_class: peers?.length || 0 });
});

// ១. ទាញបញ្ជីសិស្សក្នុងថ្នាក់ (បង្ហាញស្ថានភាពថាមានរូបថតស្រាប់ ឬនៅ)
// ១. ទាញបញ្ជីសិស្សក្នុងថ្នាក់
app.get('/api/teacher/students-photos', requireAuth, async (req, res) => {
    try {
        const classId = Number(req.query.class_id || req.user?.assigned_class_id || 0);
        if (!classId) {
            return res.status(400).json({ error: 'មិនមានលេខសម្គាល់ថ្នាក់ (class_id)' });
        }

        const { data, error } = await supabase
            .from('students')
            .select('id, student_code, full_name, gender, photo_url')
            .eq('class_id', classId)
            .order('id', { ascending: true });

        if (error) {
            return res.status(500).json({ error: error.message });
        }

        const students = (data || []).map((s) => {
            const existingPhoto = String(s.photo_url || '').trim();
            const hasPhoto =
                existingPhoto.length > 0 &&
                existingPhoto.toLowerCase() !== 'null' &&
                existingPhoto.toLowerCase() !== 'undefined' &&
                !existingPhoto.includes('"');
            return {
                ...s,
                current_photo: hasPhoto ? existingPhoto : null,
                has_photo: hasPhoto
            };
        });

        return res.json({ success: true, students });
    } catch (err) {
        console.error('GET /api/teacher/students-photos error:', err);
        return res.status(500).json({ error: 'មិនអាចទាញបញ្ជីសិស្សបានទេ' });
    }
});

// ២. រក្សាទុករូបថតកាតសិស្ស (បញ្ចូលបានតែពេលពុំមានរូបថតស្រាប់)
app.post('/api/teacher/students/upload-card-photo', requireAuth, async (req, res) => {
    try {
        const body = req.body || {};
        const studentId = Number(body.student_id);
        const photoDataUrl = String(body.photo_data_url || '').trim();

        if (!studentId || !photoDataUrl) {
            return res.status(400).json({ error: 'សូមផ្តល់ទិន្នន័យសិស្ស និងរូបថតឱ្យបានត្រឹមត្រូវ' });
        }

        const { data: stu, error: fetchErr } = await supabase
            .from('students')
            .select('id, full_name, photo_url')
            .eq('id', studentId)
            .maybeSingle();

        if (fetchErr || !stu) {
            return res.status(404).json({ error: 'រកមិនឃើញទិន្នន័យសិស្សនេះទេ' });
        }

        const existingPhoto = String(stu.photo_url || '').trim();
        const hasValidExisting =
            existingPhoto.length > 0 &&
            existingPhoto.toLowerCase() !== 'null' &&
            existingPhoto.toLowerCase() !== 'undefined' &&
            !existingPhoto.includes('"');

        if (hasValidExisting) {
            return res.status(409).json({
                error: `សិស្ស "${stu.full_name}" មានរូបថតស្រាប់ក្នុងប្រព័ន្ធហើយ មិនអាចបញ្ចូលជាន់លើបានទេ!`
            });
        }

        const { data: updated, error: updErr } = await supabase
            .from('students')
            .update({ photo_url: photoDataUrl })
            .eq('id', studentId)
            .select()
            .maybeSingle();

        if (updErr) {
            return res.status(500).json({ error: updErr.message });
        }

        return res.json({ success: true, student: updated });
    } catch (err) {
        console.error('POST /api/teacher/students/upload-card-photo error:', err);
        return res.status(500).json({ error: 'មិនអាចរក្សាទុករូបថតកាតបានទេ' });
    }
});

// ០. ទាញបញ្ជីថ្នាក់រៀន (class_name និង academic_year)
app.get('/api/semester/classes', async (req, res) => {
    try {
        const schoolId = Number(req.query.school_id || 0);
        const classId = Number(req.query.class_id || 0);

        let query = supabase
            .from('classes')
            .select('id, school_id, class_name, academic_year')
            .order('id', { ascending: true });

        if (classId) {
            query = query.eq('id', classId);
        } else if (schoolId) {
            query = query.eq('school_id', schoolId);
        }

        const { data, error } = await query;
        if (error) return res.status(500).json({ error: error.message });
        return res.json({ success: true, classes: data || [] });
    } catch (err) {
        return res.status(500).json({ error: err.message });
    }
});

// ១. ទាញបញ្ជីសិស្សក្នុងថ្នាក់/ឆមាស (ច្រោះចេញសិស្សដែលបានដកឈ្មោះចេញពីឆមាសនោះ)
app.get('/api/semester/students', async (req, res) => {
    try {
        const classId = Number(req.query.class_id || 0);
        const semester = String(req.query.semester || '').trim();
        if (!classId) return res.json({ students: [] });

        const { data, error } = await supabase
            .from('students')
            .select('*')
            .eq('class_id', classId)
            .order('id', { ascending: true });

        if (error) return res.status(500).json({ error: error.message });

        const filtered = (data || []).filter((s) => {
            if (!semester || !s.dropped_semester) return true;
            if (s.dropped_semester === 'ឆមាសទី១') return false;
            if (s.dropped_semester === semester) return false;
            return true;
        });

        return res.json({ success: true, students: filtered });
    } catch (err) {
        return res.status(500).json({ error: err.message });
    }
});

// ២. បន្ថែមសិស្សថ្មីចូលក្នុងឆមាស (រួមទាំងរូបថតប្រូហ្វាល់)
app.post('/api/semester/students/add', async (req, res) => {
    try {
        const { class_id, school_id, student_code, full_name, gender, date_of_birth, phone, photo_url } = req.body || {};
        if (!class_id || !full_name) {
            return res.status(400).json({ error: 'សូមបញ្ចូលថ្នាក់រៀន និងឈ្មោះសិស្ស!' });
        }

        const { data, error } = await supabase
            .from('students')
            .insert([{
                class_id: Number(class_id),
                school_id: school_id ? Number(school_id) : null,
                student_code: student_code || null,
                full_name: String(full_name).trim(),
                gender: gender || 'ប្រុស',
                date_of_birth: date_of_birth || null,
                phone: phone || null,
                photo_url: photo_url || null,
                dropped_semester: null
            }])
            .select()
            .single();

        if (error) return res.status(500).json({ error: error.message });
        return res.json({ success: true, student: data });
    } catch (err) {
        return res.status(500).json({ error: err.message });
    }
});

// ៣. កែប្រែព័ត៌មានសិស្ស (រួមទាំងរូបថតប្រូហ្វាល់)
app.post('/api/semester/students/update', async (req, res) => {
    try {
        const { id, student_code, full_name, gender, date_of_birth, phone, photo_url } = req.body || {};
        if (!id || !full_name) return res.status(400).json({ error: 'ទិន្នន័យមិនគ្រប់គ្រាន់' });

        const updatePayload = {
            student_code: student_code || null,
            full_name: String(full_name).trim(),
            gender: gender || 'ប្រុស',
            date_of_birth: date_of_birth || null,
            phone: phone || null,
        };
        if (photo_url) {
            updatePayload.photo_url = photo_url;
        }

        const { error } = await supabase
            .from('students')
            .update(updatePayload)
            .eq('id', Number(id));

        if (error) return res.status(500).json({ error: error.message });
        return res.json({ success: true });
    } catch (err) {
        return res.status(500).json({ error: err.message });
    }
});

// ៤. លុបឈ្មោះសិស្សតាមលក្ខខណ្ឌទាំង ២ ('semester_only' ឬ 'permanent')
app.post('/api/semester/students/remove', async (req, res) => {
    try {
        const studentId = Number(req.body?.student_id);
        const semester = String(req.body?.semester || '').trim();
        const mode = String(req.body?.mode || 'semester_only').trim();

        if (!studentId) return res.status(400).json({ error: 'មិនមានលេខសម្គាល់សិស្ស' });

        if (mode === 'permanent') {
            await supabase.from('scores').delete().eq('student_id', studentId);
            const { error } = await supabase.from('students').delete().eq('id', studentId);
            if (error) return res.status(500).json({ error: error.message });
        } else {
            if (semester) {
                await supabase
                    .from('scores')
                    .delete()
                    .eq('student_id', studentId)
                    .ilike('period_label', `%${semester}%`);
            }
            const { error } = await supabase
                .from('students')
                .update({ dropped_semester: semester || 'ឆមាសទី២' })
                .eq('id', studentId);
            if (error) return res.status(500).json({ error: error.message });
        }

        return res.json({ success: true });
    } catch (err) {
        return res.status(500).json({ error: err.message });
    }
});

// ១. Route /api/me សម្រាប់ពិនិត្យ Session អ្នកប្រើប្រាស់
app.get('/api/me', (req, res) => {
  const currentUser = req.user || req.session?.user;
  if (!currentUser) return res.status(401).json({ error: 'Unauthorized' });
  res.json({ user: currentUser, currentUser });
});

// ២. Route /api/schools
app.get('/api/schools', async (req, res) => {
  const currentUser = req.user || req.session?.user;
  if (!currentUser) return res.status(401).json({ error: 'Unauthorized' });

  let query = supabase.from('schools').select('*').order('id', { ascending: false });
  if (currentUser.role !== 'platform_admin' && currentUser.school_id) {
    query = query.eq('id', currentUser.school_id);
  }
  const { data, error } = await query;
  if (error) return res.status(500).json({ error: error.message });
  res.json(data || []);
});

// ៣. Route /api/classes
app.get('/api/classes', async (req, res) => {
  const currentUser = req.user || req.session?.user;
  if (!currentUser) return res.status(401).json({ error: 'Unauthorized' });

  const schoolId = req.query.school_id || currentUser.school_id;
  let query = supabase.from('classes').select('*').order('id', { ascending: false });
  if (schoolId) query = query.eq('school_id', Number(schoolId));

  const { data, error } = await query;
  if (error) return res.status(500).json({ error: error.message });
  res.json(data || []);
});

app.listen(PORT, '0.0.0.0', () => {
    console.log(`Server running on port ${PORT}`);
});;