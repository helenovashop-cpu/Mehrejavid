<?php
// Copy this file to config.php and fill in your values.
// config.php is git-ignored — NEVER commit real keys.
return [
  'najva_api_key'          => '',   // Najva SMS API key
  'najva_sender_line'      => '',   // your approved sender line
  // Online donations through Tcart (optional; see docs/en/multi-charity-setup.md)
  'tcart_api_key'          => '',   // API key from the Tcart seller panel (the sandbox key while tcart_sandbox is true)
  'tcart_callback_secret'  => '',   // signing secret from the same page; verifies payment notifications
  'tcart_sandbox'          => true, // true = Tcart sandbox, no real money; set to false to go live
  'site_url'               => '',   // public address of this folder, e.g. https://example.ir (empty = detect)
  'admin_initial_password' => '',   // leave empty to auto-generate (saved in data/INITIAL_ADMIN_PASSWORD.txt)
];
