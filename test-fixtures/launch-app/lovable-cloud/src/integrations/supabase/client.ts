// Lovable Cloud style client: the project is Lovable's, so there is no Supabase account to connect.
import { createClient } from '@supabase/supabase-js';

const SUPABASE_URL = 'https://abcdefghijklmnopqrst.supabase.co';
const SUPABASE_PUBLISHABLE_KEY = 'sb_publishable_fixtureKeyForLaunchTests01';

export const supabase = createClient(SUPABASE_URL, SUPABASE_PUBLISHABLE_KEY);
