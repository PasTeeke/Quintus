// Listes de TLD pour le module de typosquatting.
// - COMMON_TLDS : sous-ensemble rapide (les plus usurpés).
// - ALL_TLDS    : liste étoffée hors-ligne (tous les ccTLD + gTLD historiques +
//   nombreux nouveaux gTLD). Au build, l'image télécharge en plus la liste IANA
//   COMPLÈTE dans /opt/tlds.txt ; si présente, elle est fusionnée à l'exécution.

export const COMMON_TLDS = (
  "com net org info biz co io app dev online site website xyz top club shop store " +
  "tech cloud email link click live life world today news blog me tv cc us uk fr eu " +
  "de es it nl be ch ca ru cn jp in au br mobi pro name vip pw"
).split(/\s+/).filter(Boolean);

// ccTLD (codes pays) — quasi-exhaustif.
const CC = (
  "ac ad ae af ag ai al am ao aq ar as at au aw ax az ba bb bd be bf bg bh bi bj bm " +
  "bn bo br bs bt bw by bz ca cc cd cf cg ch ci ck cl cm cn co cr cu cv cw cx cy cz " +
  "de dj dk dm do dz ec ee eg eh er es et eu fi fj fk fm fo fr ga gb gd ge gf gg gh " +
  "gi gl gm gn gp gq gr gs gt gu gw gy hk hm hn hr ht hu id ie il im in io iq ir is " +
  "it je jm jo jp ke kg kh ki km kn kp kr kw ky kz la lb lc li lk lr ls lt lu lv ly " +
  "ma mc md me mg mh mk ml mm mn mo mp mq mr ms mt mu mv mw mx my mz na nc ne nf ng " +
  "ni nl no np nr nu nz om pa pe pf pg ph pk pl pm pn pr ps pt pw py qa re ro rs ru " +
  "rw sa sb sc sd se sg sh si sj sk sl sm sn so sr ss st su sv sx sy sz tc td tf tg " +
  "th tj tk tl tm tn to tr tt tv tw tz ua ug uk us uy uz va vc ve vg vi vn vu wf ws " +
  "ye yt za zm zw"
).split(/\s+/).filter(Boolean);

// gTLD historiques.
const LEGACY = (
  "com net org info biz name pro mobi asia jobs tel travel aero coop museum cat post " +
  "int gov edu mil xxx"
).split(/\s+/).filter(Boolean);

// Nouveaux gTLD fréquemment utilisés / usurpés.
const NEW = (
  "io co app dev page dog run tube blog wiki news site online website web webcam space " +
  "store shop shopping deals sale discount coupon buy market boutique fashion style " +
  "click link click.ly cloud host hosting server systems network digital data email " +
  "mail media tv video film movie music audio radio fm live stream watch show play " +
  "game games fun cool wtf lol tech technology software computer download apps ai ml " +
  "api codes tools guru expert center zone area city land estate homes house rentals " +
  "properties realty build construction design studio art gallery photo photos pics " +
  "graphics ink pizza coffee beer bar cafe restaurant menu recipes kitchen wine bike " +
  "golf ski surf yoga fit fitness diet gym health care clinic dental doctor hospital " +
  "church faith bible gift gifts toys baby kids school academy education courses degree " +
  "university college institute science engineering finance financial fund money bank " +
  "cash capital credit loan loans insurance tax accountant accountants legal law lawyer " +
  "attorney business company enterprises industries ventures holdings group team works " +
  "work jobs careers agency consulting management partners associates services solutions " +
  "support directory guide review reviews rip best plus vip gold silver diamond black " +
  "red blue green pink love kiss dating sexy singles wedding cam chat social community " +
  "forum press report blog vlog wiki world global international worldwide africa asia " +
  "nyc london berlin paris tokyo miami vegas ryukyu quebec vip today now direct express " +
  "one page site fun life live cool top xyz club vip ltd inc llc gmbh sarl srl plc " +
  "corp company co org ngo foundation charity fund gives give network exchange trade " +
  "trading markets fund capital investments holdings partners"
).split(/\s+/).filter(Boolean);

export const ALL_TLDS = [...new Set([...LEGACY, ...CC, ...NEW])].filter((t) => /^[a-z]{2,}$/.test(t));
