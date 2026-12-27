// Fill in url and key. The anon/publishable key is public by design; NEVER put the service_role key here.
const CFG = { url: 'https://orldfixstbquloftcwvd.supabase.co/rest/v1/', key: 'sb_publishable_EiIiwWIAdTuObLEsPDYQdg_dINLjZaS', wa: '916397805100', name: 'Svarna Atelier' };
const db = supabase.createClient(CFG.url, CFG.key);
const $ = s => document.querySelector(s);
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => `&#${c.charCodeAt(0)};`);
const inr = n => '₹' + Number(n).toLocaleString('en-IN');
