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

        // ២. ពិនិត្យការចូលគណនីតាម Flutter Mobile App (Authorization: Bearer <token>)
        const authHeader = req.headers.authorization || '';
        if (authHeader.startsWith('Bearer ')) {
            const rawToken = authHeader.slice(7).trim();
            if (rawToken) {
                // ករណី Token ជាប្រភេទ "student:5" (ប្រធានថ្នាក់ ឬ សិស្ស)
                if (rawToken.startsWith('student:')) {
                    const stuId = Number(rawToken.split(':')[1]);
                    if (stuId) {
                        const { data: stu } = await supabase
                            .from('students')
                            .select('*')
                            .eq('id', stuId)
                            .maybeSingle();

                        if (stu) {
                            const rawRole = String(stu.student_role || '').toLowerCase().trim();
                            const role = ['monitor', 'class_monitor', 'ប្រធានថ្នាក់'].includes(rawRole)
                                ? 'monitor'
                                : 'student';
                            req.user = {
                                id: `student:${stu.id}`,
                                student_id: stu.id,
                                full_name: stu.full_name || stu.student_code,
                                username: stu.student_code,
                                role,
                                school_id: stu.school_id,
                                assigned_class_id: stu.class_id,
                                is_active: true
                            };
                            return next();
                        }
                    }
                }

                // ករណី Token ជាប្រភេទ "subject_teacher:1" (គ្រូមុខវិជ្ជា)
                if (rawToken.startsWith('subject_teacher:')) {
                    const stId = Number(rawToken.split(':')[1]);
                    if (stId) {
                        const { data: st } = await supabase
                            .from('subject_teachers')
                            .select('*')
                            .eq('id', stId)
                            .maybeSingle();

                        if (st) {
                            req.user = {
                                id: `subject_teacher:${st.id}`,
                                subject_teacher_id: st.id,
                                full_name: st.teacher_name,
                                username: st.phone || st.teacher_name,
                                role: 'subject_teacher',
                                school_id: st.school_id,
                                assigned_class_id: st.class_id,
                                subject_name: st.subject_name,
                                is_active: true
                            };
                            return next();
                        }
                    }
                }

                // ករណី Token ជាលេខ ID ធម្មតា -> រកក្នុងតារាង users ជាមុន
                const { data: user, error } = await supabase
                    .from('users')
                    .select('*')
                    .eq('id', rawToken)
                    .maybeSingle();

                if (user && !error) {
                    req.user = user;
                    return next();
                }

                // Fallback: បើរកមិនឃើញក្នុង users ទេ សាករកក្នុងតារាង students តាម id
                const numId = Number(rawToken);
                if (numId) {
                    const { data: stuFallback } = await supabase
                        .from('students')
                        .select('*')
                        .eq('id', numId)
                        .maybeSingle();

                    if (stuFallback) {
                        const rawRole = String(stuFallback.student_role || '').toLowerCase().trim();
                        const role = ['monitor', 'class_monitor', 'ប្រធានថ្នាក់'].includes(rawRole)
                            ? 'monitor'
                            : 'student';
                        req.user = {
                            id: stuFallback.id,
                            student_id: stuFallback.id,
                            full_name: stuFallback.full_name || stuFallback.student_code,
                            username: stuFallback.student_code,
                            role,
                            school_id: stuFallback.school_id,
                            assigned_class_id: stuFallback.class_id,
                            is_active: true
                        };
                        return next();
                    }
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