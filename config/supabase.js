require('dotenv').config();
const { createClient } = require('@supabase/supabase-js');

const supabaseUrl = process.env.SUPABASE_URL;
const supabaseKey = process.env.SUPABASE_SERVICE_ROLE_KEY || process.env.SUPABASE_ANON_KEY;

if (!supabaseUrl || !supabaseKey) {
    console.error('❌ បាត់ SUPABASE_URL ឬ SUPABASE_SERVICE_ROLE_KEY ក្នុងហ្វាល់ .env');
}

const supabase = createClient(supabaseUrl, supabaseKey);

module.exports = supabase;