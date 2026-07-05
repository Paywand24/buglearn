<?php
/**
 * BugFond — Wordlist Generator v2
 *
 * Generates up to 2,000,000+ credential combinations.
 * Mixes: names, numbers, symbols, years, leet speak, keyboard patterns.
 *
 * GET params:
 *   mode   = creds | usernames | passwords | names
 *   count  = target count (max 2000000)
 *   format = text (default) | json
 */

header('Content-Type: text/plain; charset=utf-8');
header('X-Content-Type-Options: nosniff');

$mode   = $_GET['mode'] ?? 'creds';
$count  = min(max((int)($_GET['count'] ?? 5000), 1), 2000000);
$format = $_GET['format'] ?? 'text';

if ($format === 'json') {
    header('Content-Type: application/json; charset=utf-8');
}

// ═══════════════════════════════════════════════════════════════
//  WORD BANKS
// ═══════════════════════════════════════════════════════════════

$baseNames = [
    'admin','root','user','test','guest','info','support','sales','manager',
    'administrator','superadmin','sysadmin','webmaster','dev','developer',
    'backup','demo','office','mail','service','help','host','postmaster',
    'security','staff','temp','tester','dba','mysql','postgres','oracle',
    'sa','sqladmin','server','ftp','nobody','operator','master','system',
    'sys','deploy','ci','build','jenkins','git','deployer','ansible',
    'docker','k8s','www','http','web','app','api','backend','frontend',
    'bot','cron','daemon','monitor','proxy','cache','queue','worker',
    'editor','author','moderator','subscriber','member','account','client',
    'customer','partner','vendor','supplier','tenant','reseller','affiliate',
];

$firstNames = [
    'james','john','robert','michael','david','william','richard','joseph',
    'thomas','charles','christopher','daniel','matthew','anthony','mark',
    'donald','steven','paul','andrew','joshua','kenneth','kevin','brian',
    'george','edward','ronald','timothy','jason','jeffrey','ryan','jacob',
    'gary','nicholas','eric','jonathan','stephen','larry','justin','scott',
    'brandon','benjamin','samuel','raymond','gregory','frank','patrick',
    'jack','dennis','jerry','alexander','tyler','aaron','jose','adam',
    'nathan','henry','peter','zachary','douglas','harold','carl','arthur',
    'mary','patricia','jennifer','linda','barbara','elizabeth','susan',
    'jessica','sarah','karen','lisa','nancy','betty','margaret','sandra',
    'ashley','dorothy','kimberly','emily','donna','michelle','carol',
    'amanda','melissa','deborah','stephanie','rebecca','sharon','laura',
    'cynthia','kathleen','amy','angela','shirley','anna','brenda','pamela',
    'emma','nicole','helen','samantha','katherine','christine','debra',
    'rachel','carolyn','janet','catherine','maria','heather','diane','ruth',
    'julie','olivia','joyce','virginia','victoria','kelly','lauren','christina',
    'joan','evelyn','judith','megan','andrea','cheryl','hannah','jacqueline',
    'martha','gloria','teresa','ann','sara','madison','frances','kathryn',
    'janice','jean','abigail','alice','judy','sophia','grace','denise',
];

$lastNames = [
    'smith','johnson','williams','brown','jones','garcia','miller','davis',
    'rodriguez','martinez','hernandez','lopez','gonzalez','wilson','anderson',
    'thomas','taylor','moore','jackson','martin','lee','perez','thompson',
    'white','harris','sanchez','clark','ramirez','lewis','robinson','walker',
    'young','allen','king','wright','scott','torres','nguyen','hill',
    'flores','green','adams','nelson','baker','hall','rivera','campbell',
    'mitchell','carter','roberts','gomez','phillips','evans','turner','diaz',
    'parker','cruz','edwards','collins','reyes','stewart','morris','murphy',
    'cook','rogers','gutierrez','ortiz','morgan','cooper','peterson','bailey',
    'reed','kelly','howard','ramos','kim','cox','ward','richardson',
    'watson','brooks','chavez','wood','james','bennett','gray','mendoza',
    'ruiz','hughes','price','alvarez','castillo','sanders','patel','myers',
    'long','ross','foster','jimenez','powell','jenkins','perry','Russell',
    'sullivan','bell','coleman','butler','henderson','barnes','gonzales',
    'fisher','vasquez','simmons','patterson','jordan','reynolds','hamilton',
];

$basePasswords = [
    'password','123456','12345678','1234','qwerty','admin','letmein',
    'welcome','monkey','dragon','baseball','football','iloveyou','trustno1',
    'sunshine','master','123123','654321','passw0rd','changeme','secret',
    'P@ssw0rd','p@ssw0rd','admin123','P@ssword1','Abcd1234','Password1',
    'Password123','changeme123','Test1234','qwerty123','letmein123',
    'welcome1','pass123','pass1234','hello123','love123','money123',
    'access123','master123','shadow123','michael1','jennifer1','buster1',
    'soccer1','hockey1','ranger1','charlie1','buster123','thomas1',
    'computer','whatever','nothing','jordan','asshole','michael','ashley',
    'jessica','charlie','loveme','golf','cheese','pepper','daniel',
    'robert','thomas','hunter','charmer','fuckyou','biteme','matthew',
    'bailey','ranger','buster','thunder','tucker','harley','spencer',
    'yellow','dallas','yankees','philly','arsenal','london','diamond',
];

$dictionary = [
    'password','qwerty','abc123','monkey','master','dragon','login',
    'princess','starwars','solo','passw0rd','master123','admin123',
    'root123','toor','default','system','server','database','backup',
    'login123','secret','hidden','private','secure','safety','firewall',
    'network','internet','wireless','bluetooth','gateway','terminal',
    'console','command','shell','script','binary','source','debug',
    'kernel','module','package','library','archive','folder','desktop',
    'download','upload','stream','broadcast','mirror','shadow','phantom',
    'shadow123','phantom123','cyber123','ninja123','matrix123','neo123',
];

// ═══════════════════════════════════════════════════════════════
//  PATTERN GENERATORS
// ═══════════════════════════════════════════════════════════════

$years     = range(1990, 2030);
$singleNum = range(0, 9);
$doubleNum = ['00','01','02','03','04','05','06','07','08','09','10','11','12',
              '13','14','15','16','17','18','19','20','21','22','23','24','25',
              '26','27','28','29','30','31','32','33','44','55','66','77','88','99',
              '100','123','234','345','456','567','678','789','999','1000','1234'];
$symbols   = ['!','@','#','$','%','&','*','?','+','=','.',',','-','_','~'];
$leetMap   = ['a'=>'@','e'=>'3','i'=>'1','o'=>'0','s'=>'$','t'=>'7','b'=>'8','g'=>'9','l'=>'1','h'=>'#'];

function leetConvert(string $word): string {
    global $leetMap;
    return strtr(strtolower($word), $leetMap);
}

function capitalize(string $word): string {
    return ucfirst($word);
}

function allCaps(string $word): string {
    return strtoupper($word);
}

// ═══════════════════════════════════════════════════════════════
//  STREAMING GENERATOR (memory-safe)
// ═══════════════════════════════════════════════════════════════

$generated = 0;
$seen = [];
$buffer = [];
$bufferSize = 1000;

function emitPair(string $u, string $p): void {
    global $generated, $seen, $buffer, $bufferSize, $count, $mode;
    if ($generated >= $count) return;

    $key = ($mode === 'usernames') ? $u : (($mode === 'passwords') ? $p : "$u:$p");
    if (isset($seen[$key])) return;
    $seen[$key] = true;

    $buffer[] = $key;
    $generated++;

    if (count($buffer) >= $bufferSize) {
        flushBuffer();
    }
}

function emitRaw(string $line): void {
    global $generated, $seen, $buffer, $bufferSize, $count;
    if ($generated >= $count) return;
    if (isset($seen[$line])) return;
    $seen[$line] = true;
    $buffer[] = $line;
    $generated++;
    if (count($buffer) >= $bufferSize) {
        flushBuffer();
    }
}

function flushBuffer(): void {
    global $buffer;
    if (empty($buffer)) return;
    echo implode("\n", $buffer) . "\n";
    $buffer = [];
    if (ob_get_level() > 0) ob_flush();
    flush();
}

function shouldStop(): bool {
    global $generated, $count;
    return $generated >= $count;
}

// ═══════════════════════════════════════════════════════════════
//  PHASE 1: High-probability base combos
// ═══════════════════════════════════════════════════════════════
foreach ($baseNames as $u) {
    foreach ($basePasswords as $p) {
        emitPair($u, $p);
        if (shouldStop()) break 2;
    }
}

// username = password variants
foreach ($baseNames as $u) {
    emitPair($u, $u);
    emitPair($u, capitalize($u));
    emitPair($u, allCaps($u));
    emitPair($u, $u . '1');
    emitPair($u, $u . '12');
    emitPair($u, $u . '123');
    emitPair($u, $u . '!@#');
    emitPair($u, $u . '123!');
    emitPair($u, $u . '@123');
    emitPair($u, '!' . $u);
    emitPair($u, '@' . $u);
    if (shouldStop()) break;
}

// ═══════════════════════════════════════════════════════════════
//  PHASE 2: Name + Number combos (first/last names)
// ═══════════════════════════════════════════════════════════════

$allNames = array_merge($firstNames, $lastNames);

// name + years
foreach ($allNames as $n) {
    foreach ($years as $y) {
        emitPair($n, $n . $y);
        emitPair($n, capitalize($n) . $y);
        emitPair($n, $y . $n);
        if (shouldStop()) break 2;
    }
}

// name + simple numbers
foreach ($allNames as $n) {
    foreach ($doubleNum as $num) {
        emitPair($n, $n . $num);
        emitPair($n, $n . '!' . $num);
        emitPair($n, $n . '@' . $num);
        emitPair($n, $n . '#' . $num);
        if (shouldStop()) break 2;
    }
}

// name + single digit
foreach ($allNames as $n) {
    foreach ($singleNum as $d) {
        emitPair($n, $n . $d);
        emitPair($n, $n . $d . $d);
        emitPair($n, $n . $d . $d . $d);
        emitPair($n, capitalize($n) . $d);
        emitPair($n, $n . '!' . $d);
        if (shouldStop()) break 2;
    }
}

// ═══════════════════════════════════════════════════════════════
//  PHASE 3: Leet speak transformations
// ═══════════════════════════════════════════════════════════════

$leetWords = array_merge($basePasswords, $dictionary, ['admin','password','welcome','hacker','security','access','system','master','secret','ninja','cyber','ghost','dragon','shadow','phantom','thunder','winter','summer','spring','autumn']);

foreach ($leetWords as $w) {
    $leet = leetConvert($w);
    if ($leet === $w) continue;

    foreach ($allNames as $n) {
        emitPair($n, $w);
        emitPair($n, $leet);
        emitPair($n, capitalize($w));
        emitPair($n, allCaps($w));
        if (shouldStop()) break 2;
    }

    foreach ($singleNum as $d) {
        emitPair('admin', $leet . $d);
        emitPair('admin', $w . $d . $d);
        if (shouldStop()) break;
    }
    foreach ($doubleNum as $num) {
        emitPair('admin', $leet . $num);
        if (shouldStop()) break;
    }
}

// ═══════════════════════════════════════════════════════════════
//  PHASE 4: Symbol + Name + Number combos
// ═══════════════════════════════════════════════════════════════

foreach ($baseNames as $u) {
    foreach ($symbols as $s) {
        emitPair($u, $s . $u . '1');
        emitPair($u, $u . $s . '123');
        emitPair($u, $u . '1' . $s);
        emitPair($u, capitalize($u) . $s . '1');
        if (shouldStop()) break 2;
    }
}

// ═══════════════════════════════════════════════════════════════
//  PHASE 5: Date-based patterns
// ═══════════════════════════════════════════════════════════════

$days   = ['01','02','03','04','05','06','07','08','09','10','11','12',
           '13','14','15','16','17','18','19','20','21','22','23','24',
           '25','26','27','28','29','30','31'];
$months = ['01','02','03','04','05','06','07','08','09','10','11','12'];

foreach ($allNames as $n) {
    foreach ($days as $d) {
        foreach ($months as $m) {
            $dm = $d . $m;
            $md = $m . $d;
            emitPair($n, $dm);
            emitPair($n, $md);
            emitPair($n, $n . $dm);
            emitPair($n, $n . $md);
            emitPair($n, $n . $dm . '!');
            emitPair($n, capitalize($n) . $dm);
            if (shouldStop()) break 3;
        }
    }
}

// ═══════════════════════════════════════════════════════════════
//  PHASE 6: Password + Symbol + Number (no name required)
// ═══════════════════════════════════════════════════════════════

foreach ($basePasswords as $p) {
    foreach ($singleNum as $d) {
        emitPair('admin', $p . $d);
        emitPair('admin', $p . $d . $d);
        emitPair('admin', capitalize($p) . $d);
        emitPair('admin', allCaps($p) . $d);
        if (shouldStop()) break;
    }
    foreach ($symbols as $s) {
        emitPair('admin', $p . $s);
        emitPair('admin', $p . $s . '123');
        emitPair('admin', $s . $p);
        emitPair('admin', capitalize($p) . $s);
        if (shouldStop()) break;
    }
    foreach ($doubleNum as $n2) {
        emitPair('admin', $p . $n2);
        if (shouldStop()) break;
    }
}

// ═══════════════════════════════════════════════════════════════
//  PHASE 7: Keyboard pattern passwords
// ═══════════════════════════════════════════════════════════════

$kbRows = [
    'qwerty','asdfgh','zxcvbn','qazwsx','edcrfv','tgbyhn',
    '1qaz2wsx','3edc4rfv','5tgb6yhn','7ujm8ik,',
    'qwertyuiop','asdfghjkl','zxcvbnm',
    '!qaz@wsx','$rfv','!QAZ@WSX',
    'qwerty1','qwerty!','asdf1234','zxcv123',
    '1q2w3e4r','5t6y7u8i','q1w2e3r4','a1s2d3f4','z1x2c3v4',
    'qwe123','asd123','zxc123','abc123','aaa111',
];

foreach ($kbRows as $kb) {
    emitPair('admin', $kb);
    emitPair('test', $kb);
    emitPair('user', $kb);
    foreach ($singleNum as $d) {
        emitPair('admin', $kb . $d);
        if (shouldStop()) break;
    }
    if (shouldStop()) break;
}

// ═══════════════════════════════════════════════════════════════
//  PHASE 8: Season + Word + Year + Symbol
// ═══════════════════════════════════════════════════════════════

$seasons = ['spring','summer','autumn','winter','fall','christmas','easter','halloween'];
$months2 = ['january','february','march','april','may','june','july','august','september','october','november','december'];

foreach (array_merge($seasons, $months2) as $sw) {
    foreach ($allNames as $u) {
        emitPair($u, $sw);
        emitPair($u, capitalize($sw));
        emitPair($u, $sw . '123');
        emitPair($u, $sw . '!@#');
        emitPair($u, $sw . '2024');
        emitPair($u, $sw . '2025');
        emitPair($u, $sw . '1');
        emitPair($u, $u . $sw);
        emitPair($u, $u . capitalize($sw));
        if (shouldStop()) break 2;
    }
}

// ═══════════════════════════════════════════════════════════════
//  PHASE 9: Tech/brand combos
// ═══════════════════════════════════════════════════════════════

$brands = ['google','microsoft','amazon','apple','facebook','meta','twitter',
    'github','gitlab','docker','kubernetes','linux','ubuntu','centos',
    'debian','redhat','windows','apache','nginx','mysql','oracle','mongodb',
    'redis','python','javascript','php','java','ruby','rust','swift',
    'kotlin','typescript','react','vue','angular','laravel','django','flask',
    'rails','spring','jenkins','terraform','ansible','puppet','vagrant',
    'cisco','dell','hp','ibm','intel','nvidia','samsung','sony','tesla',
    'netflix','spotify','airbnb','slack','zoom','teams','notion','figma',
    'tiktok','instagram','youtube','reddit','discord','telegram','whatsapp',
];

foreach ($brands as $b) {
    foreach ($allNames as $u) {
        emitPair($u, $b);
        emitPair($u, $b . '123');
        emitPair($u, $b . '!@#');
        emitPair($u, $b . '2024');
        emitPair($u, $b . '2025');
        emitPair($u, capitalize($b));
        emitPair($u, $b . $u);
        emitPair($u, $u . $b);
        emitPair($u, leetConvert($b));
        if (shouldStop()) break 2;
    }
}

// ═══════════════════════════════════════════════════════════════
//  PHASE 10: Numeric-heavy passwords (phone-like, PINs, sequences)
// ═══════════════════════════════════════════════════════════════

// PINs
$pins = [];
for ($i = 0; $i <= 9999; $i++) {
    $pins[] = str_pad((string)$i, 4, '0', STR_PAD_LEFT);
}
foreach ($pins as $pin) {
    emitPair('admin', $pin);
    emitPair('root', $pin);
    emitPair('test', $pin);
    if (shouldStop()) break;
}

// Numeric sequences
$seqs = ['12345','123456','1234567','12345678','123456789','1234567890',
         '0987654321','987654321','0123456789','112233','111222','11223344',
         '121212','102030','696969','202020','1212','2020','2021','2022',
         '2023','2024','2025','2026'];
foreach ($seqs as $sq) {
    emitPair('admin', $sq);
    emitPair('root', $sq);
    emitPair('test', $sq);
    emitPair('user', $sq);
    if (shouldStop()) break;
}

// ═══════════════════════════════════════════════════════════════
//  PHASE 11: Combinatorial expansion (name + char + number + symbol)
// ═══════════════════════════════════════════════════════════════

$shortSymbols = ['!','@','#','$'];
$numbers      = ['1','12','123','1234','01','001'];
$shortYears   = ['23','24','25','26','99','00'];

foreach ($firstNames as $fn) {
    foreach ($lastNames as $ln) {
        $combo = $fn . $ln;
        emitPair('admin', $combo);
        emitPair('admin', $combo . '1');
        emitPair('admin', $combo . '12');
        emitPair('admin', $combo . '123');
        emitPair('admin', $combo . '!');
        emitPair('admin', $combo . '!@#');
        emitPair('admin', $fn . '.' . $ln);
        emitPair('admin', $fn . '.' . $ln . '1');
        emitPair('admin', $fn . '_' . $ln);
        emitPair('admin', $fn . '_' . $ln . '123');
        emitPair('admin', $ln . $fn);
        emitPair('admin', $ln . '.' . $fn);
        emitPair($fn, $ln . '123');
        emitPair($fn, $ln . '!@#');
        emitPair($ln, $fn . '123');
        if (shouldStop()) break 2;
    }
}

// ═══════════════════════════════════════════════════════════════
//  PHASE 12: Symbol prefix + word + number combos
// ═══════════════════════════════════════════════════════════════

foreach ($dictionary as $d) {
    foreach ($symbols as $s) {
        foreach ($numbers as $n) {
            emitPair('admin', $s . $d . $n);
            emitPair('admin', $d . $s . $n);
            emitPair('admin', $s . capitalize($d) . $n);
            if (shouldStop()) break 3;
        }
    }
}

// ═══════════════════════════════════════════════════════════════
//  PHASE 13: Padding — guaranteed to reach $count
// ═══════════════════════════════════════════════════════════════

$randNames  = array_merge($firstNames, $lastNames, $baseNames);
$randPass   = array_merge($basePasswords, $dictionary);
$randSymb   = array_merge($symbols, ['!@','#$',  '!#','@#','$%','!@#']);
$randNums   = array_merge($singleNum, $doubleNum, $shortYears);

$iteration = 0;
while ($generated < $count) {
    $iteration++;
    $u = $randNames[array_rand($randNames)];
    $p = $randPass[array_rand($randPass)];
    $s = $randSymb[array_rand($randSymb)];
    $n = (string)$randNums[array_rand($randNums)];
    $y = (string)$years[array_rand($years)];

    // Different combination strategies each iteration
    $strategy = $iteration % 15;
    switch ($strategy) {
        case 0:  emitPair($u, $p . $y . $s); break;
        case 1:  emitPair($u, $s . $p . $n); break;
        case 2:  emitPair($u, capitalize($p) . $n . $s); break;
        case 3:  emitPair($u, leetConvert($p) . $n); break;
        case 4:  emitPair($u, $p . $s . $y); break;
        case 5:  emitPair($u, $u . $s . $n); break;
        case 6:  emitPair($u, $p . $u . $n); break;
        case 7:  emitPair($u, allCaps($p) . $s); break;
        case 8:  emitPair($u, $n . $p . $s); break;
        case 9:  emitPair($u, $y . $p); break;
        case 10: emitPair($u, $p . $n . $s . $y); break;
        case 11: emitPair($u, $s . capitalize($p) . $y); break;
        case 12: emitPair($u, leetConvert($p) . $s . $n); break;
        case 13: emitPair($u, $u . capitalize($p) . $n); break;
        case 14: emitPair($u, $p . '!' . $n . '@' . $y); break;
    }

    // Safety: prevent infinite loop
    if ($iteration > $count * 10) break;
}

// ═══════════════════════════════════════════════════════════════
//  OUTPUT
// ═══════════════════════════════════════════════════════════════

flushBuffer();

if ($format === 'json') {
    // JSON mode: rewrite as JSON with metadata
    echo json_encode([
        'count' => $generated,
        'mode'  => $mode,
    ]);
}
