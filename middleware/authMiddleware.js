const supabase = require('../config/supabase');

async function requireAuth(req, res, next) {
    try {
        // ១. ពិនិត្យការចូលគណនីតាម Web (Passport ឬ Express Session)
        const sessionUser = req.user || (req.session && req.session.user);
        const isWebAuth = (req.isAuthenticated && req.isAuthenticated()) || Boolean(sessionUser);
        if (isWebAuth && sessionUser) {
            req.user = sessionUser;
            return next();
        }

        // ២. ពិនិត្យការចូលគណនីតាម Flutter Mobile App (Authorization: Bearer <user_id>)
        const authHeader = req.headers.authorization || '';
        if (authHeader.startsWith('Bearer ')) {
            const tokenUserId = authHeader.slice(7).trim();
            if (tokenUserId) {
                const { data: user, error } = await supabase
                    .from('users')
                    .select('*')
                    .eq('id', tokenUserId)
                    .maybeSingle();

                if (user && !error) {
                    req.user = user;
                    return next();
                }
            }
        }

        // ៣. បើជា API Request (ពី Mobile ឬ Fetch) សូមបញ្ជូន 401 JSON វិញ
        const isApiRequest =
            req.originalUrl.startsWith('/api/') ||
            (req.headers.accept && req.headers.accept.includes('application/json'));

        if (isApiRequest) {
            return res.status(401).json({ error: 'Unauthorized: សូមចូលគណនីជាមុនសិន' });
        }

        // ៤. បើជាការបើកទំព័រ Web ធម្មតា សូមបញ្ជូនទៅ /login
        return res.redirect('/login');
    } catch (err) {
        console.error('requireAuth middleware error:', err);
        if (req.originalUrl.startsWith('/api/')) {
            return res.status(500).json({ error: 'មានបញ្ហាក្នុងការផ្ទៀងផ្ទាត់សិទ្ធិ' });
        }
        return res.redirect('/login');
    }
}

function requirePlatformAdmin(req, res, next) {
    const user = req.user || (req.session && req.session.user);
    const isApiRequest =
        req.originalUrl.startsWith('/api/') ||
        (req.headers.accept && req.headers.accept.includes('application/json'));

    if (!user) {
        if (isApiRequest) {
            return res.status(401).json({ error: 'Unauthorized: សូមចូលគណនីជាមុនសិន' });
        }
        return res.redirect('/login');
    }

    if (user.role !== 'platform_admin') {
        if (isApiRequest) {
            return res.status(403).json({ error: 'បដិសេធសិទ្ធិ (403 Forbidden): សម្រាប់តែ Platform Admin ប៉ុណ្ណោះ' });
        }
        return res.status(403).send(`
            <div style="font-family: 'Battambang', sans-serif; padding: 40px; text-align: center;">
                <h2 style="color: #dc2626;">⛔ បដិសេធសិទ្ធិ (403 Forbidden)</h2>
                <p>មុខងារនេះកំណត់សម្រាប់តែ Admin អ្នកបង្កើតកម្មវិធីប៉ុណ្ណោះ។</p>
                <a href="/dashboard">ត្រឡប់ទៅ Dashboard វិញ</a>
            </div>
        `);
    }

    return next();
}

module.exports = {
    requireAuth,
    requirePlatformAdmin
};