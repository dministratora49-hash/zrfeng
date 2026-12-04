/**
 * zrfeng.top 后端（Cloudflare Worker）
 * ---------------------------------------------------------------------------
 * 提供：注册、登录、邮箱验证码、人机验证、下载门控、意见工单。
 *
 * ⚠️ 重要安全约定
 * 本文件会提交到**公开仓库**，任何人可见。因此：
 *   - 站内下载文件存在 KV（file:novel）里，绝不写进本文件；
 *   - 管理员密码存放在密钥 ADMIN_PASSWORD；
 *   - 邮件 API Key、会话签名密钥同理，全部走密钥。
 * 本文件里出现的任何明文密码/链接都等于公开。
 *
 * 需要的绑定与密钥（在 Cloudflare 控制台或 wrangler 里配置）：
 *   KV 命名空间绑定  USERS
 *   KV 键    file:novel       站内直接下载的文件（base64，不放进公开仓库）
 *   密钥 ADMIN_USERNAME     主管理员账户名（不设则不自动建号）
 *   密钥 ADMIN_PASSWORD     主管理员密码
 *   密钥 ADMIN_EMAIL        （可选）主管理员邮箱，允许用邮箱登录
 *   密钥 TRIAL_ACCOUNT      试用账户名（不设则不自动建号）
 *   密钥 TRIAL_PASSWORD     试用账户密码
 *   密钥 SESSION_SECRET     会话/验证码签名密钥（必填，任意长随机串）
 *   密钥 RESEND_API_KEY     邮件服务密钥（真发验证码用）
 *   密钥 MAIL_FROM          发件人，如 "zrfeng.top <noreply@zrfeng.top>"
 *   可选 TURNSTILE_SECRET   Cloudflare 人机验证密钥；不设则用算术题验证
 */

/* ========================== 常量配置 ========================== */

import { DurableObject } from 'cloudflare:workers';

/** 只允许这些邮箱后缀，其余一律拒绝 */
const ALLOWED_SUFFIXES = ['.com', '.cn', '.net', '.top'];

/** 会话有效期（秒）：7 天 */
const SESSION_TTL = 7 * 24 * 3600;

/** 验证码有效期（秒）：10 分钟 */
const CODE_TTL = 10 * 60;

/** 同一邮箱发送验证码的最小间隔（秒） */
const CODE_COOLDOWN = 60;

/** 设备登录票据有效期（秒）：10 分钟 */
const DEVLOGIN_TTL = 10 * 60;

/* ---------------- 账户锁定 ----------------
 * 两次独立的失败计数：
 *   登录密码错 3 次   → 锁定 10 分钟
 *   2FA 验证码错 5 次 → 锁定 10 分钟
 *
 * 两条规则的关键区别：**锁定不影响已登录的设备**。
 * 锁定只拦「新的登录尝试」，已经建立的会话照常能用 ——
 * 否则攻击者只要拿别人的密码狂试，就能把受害者正在用的账号踢下线。
 *
 * 计数存 KV：'lock:<用户名>'，带 TTL，到期自动消失。
 */
const LOCK_TTL = 10 * 60;
const LOGIN_FAIL_MAX = 3;
const TWOFA_FAIL_MAX = 5;

/** 读取账户的锁定状态；没锁返回 null */
async function getLock(env, username) {
  const rec = await env.USERS.get('lock:' + String(username || '').toLowerCase(), 'json');
  if (!rec || !rec.until || Date.now() >= rec.until) return null;
  return rec;
}

/** 锁定账户：记录原因与到期时间 */
async function lockAccount(env, username, reason) {
  const until = Date.now() + LOCK_TTL * 1000;
  await env.USERS.put(
    'lock:' + String(username || '').toLowerCase(),
    JSON.stringify({ until, reason: reason || '', at: Date.now() }),
    { expirationTtl: LOCK_TTL }
  );
  return until;
}

/** 失败计数 +1；到上限就锁定。返回 { tries, locked, until } */
async function recordFailure(env, username, kind, max) {
  const key = 'lockfail:' + kind + ':' + String(username || '').toLowerCase();
  const rec = (await env.USERS.get(key, 'json')) || { tries: 0 };
  rec.tries = (rec.tries || 0) + 1;
  rec.at = Date.now();
  if (rec.tries >= max) {
    await env.USERS.delete(key);
    const until = await lockAccount(env, username, kind);
    return { tries: rec.tries, locked: true, until };
  }
  await env.USERS.put(key, JSON.stringify(rec), { expirationTtl: LOCK_TTL * 2 });
  return { tries: rec.tries, locked: false, until: 0 };
}

/** 失败计数清零（成功一次就重置） */
async function clearFailures(env, username, kind) {
  await env.USERS.delete('lockfail:' + kind + ':' + String(username || '').toLowerCase());
}

/** 锁定期内的统一提示文案 */
function lockedMessage(rec) {
  const left = Math.max(0, Math.ceil(((rec.until || 0) - Date.now()) / 60000));
  return '密码错误次数过多，账户已锁定 ' + Math.max(1, left) + ' 分钟';
}

/** 每个账户最多记住几台设备 */
const MAX_DEVICES = 20;

/** 设备标记 Cookie 的有效期（秒）：约 400 天 */
const DEVICE_COOKIE_TTL = 400 * 24 * 3600;

/** 注销确认码有效期（秒）：10 分钟 */
const DELCODE_TTL = 10 * 60;

/** 人机验证票据有效期（秒） */
const CAPTCHA_TTL = 5 * 60;
/** 已用过的验证码签名（防止同一张票被重放） */
const CAPTCHA_USED_PREFIX = 'captcha-used:';

/* ---------------- 登录 IP 限流 ----------------
 * 账户级锁定只管「同一个账户被反复试」，挡不住拿一个 IP 轮换用户名撞库 ——
 * 每个账户只错 1 次，永远触发不了「错 3 次锁定」。
 * 这里按 IP 加一道闸：每分钟最多 LOGIN_IP_PER_MIN 次登录尝试，
 * 超了就直接回 429，连密码都不校验。
 */
const LOGIN_IP_PER_MIN = 12;
const LOGIN_IP_PREFIX = 'loginip:';
/** 会话反向索引：usess:<用户名>:<token>，用于快速踢掉某账户的全部会话 */
const SESSION_INDEX_PREFIX = 'usess:';

/* ---------------- 注册来源追踪 ----------------
 * 记录注册时的 IP / 国家，供管理员在控制台查看，也用来实现
 * 「同一 IP 下是否允许继续注册」的开关。
 */
const REG_IP_PREFIX = 'regip:';          // regip:<ip> → 该 IP 下注册过的账号数
const SIGNUP_BLOCK_KEY = 'signup:blockip';  // 是否禁止同 IP 重复注册

/** PBKDF2 迭代次数。Workers 免费版 CPU 有限，不宜过高 */
const PBKDF2_ITERATIONS = 15000;

/** 保留用户名，不允许注册（admin / 试用账户名另外由密钥决定，见 reservedNames） */
const RESERVED = new Set(['administrator', 'root', 'system', 'zrfeng']);

/* -------- 意见工单（「联系我们」页的提交工单） -------- */

/** 标题最少字数：少于这个数直接当垃圾工单销毁 */
const TICKET_TITLE_MIN = 3;

/** 正文最少字数：少于这个数直接当垃圾工单销毁 */
const TICKET_BODY_MIN = 10;

/** 标题 / 正文的硬上限，防止有人塞进一整本书 */
const TICKET_TITLE_MAX = 80;
const TICKET_BODY_MAX = 2000;

/** 联系方式最多多少字 */
const TICKET_CONTACT_MAX = 100;

/** 同一个 IP 两次提交工单的最小间隔（秒） */
const TICKET_COOLDOWN = 60;

/** 一天最多收多少条有效工单（保护 KV 免费额度：免费版每天只有 1000 次写） */
const TICKET_DAILY_MAX = 50;

/** KV 里最多保留多少条工单，超出的从最旧的开始删 */
const TICKET_MAX_KEEP = 100;

/** 工单在 KV 里的键前缀（键是 ticket:<15 位时间戳>-<随机>，字典序即时间序） */
const TICKET_PREFIX = 'ticket:';

/** 工单节奏限制的键前缀（故意和 TICKET_PREFIX 不构成包含关系，免得被一起列出来） */
const TICKET_CD_PREFIX = 'ticketcd:';

/** 管理员上次查看工单的时间（用于「有 N 条新工单」） */
const TICKET_READ_KEY = 'ticketsread';

/* ========================== 通知板块 ========================== */

/** 公开公告在 KV 里的键前缀（键是 notice:<15 位时间戳>-<随机>，字典序即时间序） */
const NOTICE_PREFIX = 'notice:';

/** 公告最多保留多少条，超出的从最旧的开始删 */
const NOTICE_MAX_KEEP = 200;

/** 公告列表分页：默认每页 10 条，前端可通过 ?limit= 调整（上限 100） */
const NOTICE_PAGE_DEFAULT = 10;
const NOTICE_PAGE_MAX = 100;

/** 公告标题 / 正文的长度限制 */
const NOTICE_TITLE_MAX = 80;
const NOTICE_BODY_MAX = 2000;
const NOTICE_TITLE_MIN = 2;
const NOTICE_BODY_MIN = 2;
const NOTICE_DAILY_MAX = 100;
/* 公告编号格式：15 位时间戳 + '-' + 6 位（十六进制随机串，或维护结束用的 end000） */
const NOTICE_ID_RE = /^\d{15}-[0-9a-z]{6}$/;

/* ========================== 简繁对照（公告繁体副本用） ==========================
 * 公告正文是简体存的，英文站有 AI 生成的英文副本；繁体站没有副本，
 * 直接显示简体字会很别扭（「站点维护通知」vs「站點維護通知」）。
 *
 * 这里内置一份「常用繁简字对照」：S2T_SRC 的每个字对应 S2T_DST 同位置的字。
 * 覆盖 2602 个常用字，够应付公告、维护提示这类短文本；
 * 生僻字转不出来就保持原样 —— 宁可留一个简体字，也不要转错。
 *
 * 数据由 OpenCC 的 s2t 表生成，纯字符映射，不需要 Workers AI。
 */
const S2T_SRC =
    '万与丑专业丛东丝丢两严丧个丰临为丽举么义乌乐乔习乡书买乱争于亏云亘亚产亩亲亵亸亿仅仆从仑仓仪们价众优伙会伛伞伟传伡伣伤伥'
    + '伦伧伪伫体余佣佥侠侣侥侦侧侨侩侪侬侭俣俦俨俩俪俫俭债倾偬偻偾偿傤傥傧储傩儿兑兖党兰关兴兹养兽冁内冈册写军农冯冲决况冻净凄'
    + '准凉减凑凛几凤凫凭凯凶击凿刍划刘则刚创删别刬刭刹刽刾刿剀剂剐剑剥剧劝办务劢动励劲劳势勋勚匀匦匮区医华协单卖占卢卤卧卫却卺'
    + '厂厅历厉压厌厍厐厕厘厢厣厦厨厩厮县叁参叆叇双发变叙叠台叶号叹叽吁吃后吓吕吗吨听启吴呐呒呓呕呖呗员呙呛呜咏咙咛咝咤咨咸响哑'
    + '哒哓哔哕哗哙哜哝哟唇唛唝唠唡唢唤啧啬啭啮啯啰啴啸喷喽喾嗫嗳嘘嘤嘱噜嚣团园囱围囵国图圆圣圹场坏块坚坛坜坝坞坟坠垄垅垆垒垦垩'
    + '垫垭垯垱垲垴埘埙埚堑堕塆墙壮声壳壶壸处备复够头夸夹夺奁奂奋奖奥妆妇妈妩妪妫姗姹娄娅娆娇娈娱娲娴婳婴婵婶媪媭嫒嫔嫱嬷孙学孪'
    + '宁宝实宠审宪宫宽宾寝对寻导寿将尔尘尝尧尴尸尽层屃屉届属屡屦屿岁岂岖岗岘岚岛岩岭岳岽岿峃峄峡峣峤峥峦峰崂崃崄崭嵘嵚嵝巅巩巯'
    + '币帅师帏帐帘帜带帧帮帱帻帼幂干并广庄庆床庐庑库应庙庞废庼廪开异弃弑张弥弪弯弹强归当录彟彦彨彻征径徕忆忏忧忾怀态怂怃怄怅怆'
    + '怜总怼怿恋恒恳恶恸恹恺恻恼恽悦悫悬悭悮悯惊惧惨惩惫惬惭惮惯愠愤愦愿慑慭懑懒懔戆戋戏戗战戬戯户扑托执扩扪扫扬扰抚抛抟抠抡抢'
    + '护报担拟拢拣拥拦拧拨择挂挚挛挜挝挞挟挠挡挢挣挤挥挦捝捞损捡换捣据掳掴掷掸掺掼揽揾揿搀搁搂搄搅携摄摅摆摇摈摊撄撑撵撷撸撺擜'
    + '擞攒敌敚敛敩数斋斓斗斩断无旧时旷旸昙昵昼昽显晋晒晓晔晕晖暂暧术朴机杀杂权杠条来杨杩杰极构枞枢枣枥枧枨枪枫枭柜柠柽栀栅标栈'
    + '栉栊栋栌栎栏树栖栗样栾桠桡桢档桤桥桦桧桨桩桪梦梼梾梿检棁棂椁椝椟椠椢椤椫椭椮楼榄榅榇榈榉榝槚槛槟槠横樯樱橥橱橹橼檩欢欤欧'
    + '歼殁殇残殒殓殚殡殴毁毂毕毙毡毵氇气氢氩氲汇汉汤汹沄沟没沣沤沥沦沧沨沩沪泞泪泶泷泸泺泻泼泽泾洁洒洼浃浅浆浇浈浉浊测浍济浏浐'
    + '浑浒浓浔浕涂涌涚涛涝涞涟涠涡涢涣涤润涧涨涩淀渊渌渍渎渐渑渔渖渗温游湾湿溁溃溅溆溇滗滚滞滟滠满滢滤滥滦滨滩滪潆潇潋潍潜潴澛'
    + '澜濑濒灏灭灯灵灶灾灿炀炉炖炜炝点炼炽烁烂烃烛烟烦烧烨烩烫烬热焕焖焘煴熏爱爷牍牦牵牺犊状犷犸犹狈狝狞独狭狮狯狰狱狲猃猎猕猡'
    + '猪猫猬献獭玑玙玚玛玮环现玱玺珐珑珰珲琎琏琐琼瑶瑷瑸璎瓒瓮瓯电画畅畴疖疗疟疠疡疬疭疮疯疱疴痈痉痒痖痨痪痫痴瘅瘆瘗瘘瘪瘫瘾瘿'
    + '癞癣癫皂皑皱皲盏盐监盖盗盘眍眦眬睁睐睑瞆瞒瞩矫矶矾矿砀码砖砗砚砜砺砻砾础硁硕硖硗硙硚确硵硷碍碛碜碱礼祃祎祢祯祷祸禀禄禅离'
    + '秃秆种秘积称秽秾稆税稣稳穑穞穷窃窍窎窑窜窝窥窦窭竖竞笃笋笔笕笺笼笾筑筚筛筜筝筹筼签筿简箓箦箧箨箩箪箫篑篓篮篯篱簖籁籴类籼'
    + '粜粝粤粪粮粽糁糇糍紧絷緼縆纟纠纡红纣纤纥约级纨纩纪纫纬纭纮纯纰纱纲纳纴纵纶纷纸纹纺纻纼纽纾线绀绁绂练组绅细织终绉绊绋绌绍'
    + '绎经绐绑绒结绔绕绖绗绘给绚绛络绝绞统绠绡绢绣绤绥绦继绨绩绪绫绬续绮绯绰绱绲绳维绵绶绷绸绹绺绻综绽绾绿缀缁缂缃缄缅缆缇缈缉'
    + '缊缋缌缍缎缏缐缑缒缓缔缕编缗缘缙缚缛缜缝缞缟缠缡缢缣缤缥缦缧缨缩缪缫缬缭缮缯缰缱缲缳缴缵罂网罗罚罢罴羁羟羡群翘翙翚耢耧耸'
    + '耻聂聋职聍联聩聪肃肠肤肮肴肾肿胀胁胆胜胧胨胪胫胶脉脍脏脐脑脓脔脚脱脶脸腊腌腘腭腻腼腽腾膑膻臜舆舣舰舱舻艰艳艺节芈芗芜芦苁'
    + '苇苈苋苌苍苎苏苧苹范茎茏茑茔茕茧荆荐荙荚荛荜荝荞荟荠荡荣荤荥荦荧荨荩荪荫荬荭荮药莅莱莲莳莴莶获莸莹莺莼萚萝萤营萦萧萨葱蒀'
    + '蒇蒉蒋蒌蒏蓝蓟蓠蓣蓥蓦蔂蔷蔹蔺蔼蕰蕲蕴薮藓藴蘖虏虑虚虫虬虮虱虽虾虿蚀蚁蚂蚃蚕蚝蚬蛊蛎蛏蛮蛰蛱蛲蛳蛴蜕蜗蜡蝇蝈蝉蝎蝼蝾螀螨'
    + '蟏衅衔补衬衮袄袅袆袜袭袯装裆裈裢裣裤裥褛褴襕见观觃规觅视觇览觉觊觋觌觍觎觏觐觑觞触觯訚詟誉誊讠计订讣认讥讦讧讨让讪讫讬训'
    + '议讯记讱讲讳讴讵讶讷许讹论讻讼讽设访诀证诂诃评诅识诇诈诉诊诋诌词诎诏诐译诒诓诔试诖诗诘诙诚诛诜话诞诟诠诡询诣诤该详诧诨诩'
    + '诪诫诬语诮误诰诱诲诳说诵诶请诸诹诺读诼诽课诿谀谁谂调谄谅谆谇谈谉谊谋谌谍谎谏谐谑谒谓谔谕谖谗谘谙谚谛谜谝谞谟谠谡谢谣谤谥'
    + '谦谧谨谩谪谫谬谭谮谯谰谱谲谳谴谵谶豮贝贞负贠贡财责贤败账货质贩贪贫贬购贮贯贰贱贲贳贴贵贶贷贸费贺贻贼贽贾贿赀赁赂赃资赅赆'
    + '赇赈赉赊赋赌赍赎赏赐赑赒赓赔赕赖赗赘赙赚赛赜赝赞赟赠赡赢赣赪赵赶趋趱趸跃跄跖跞践跶跷跸跹跻踌踪踬踯蹑蹒蹰蹿躏躜躯輼车轧轨'
    + '轩轪轫转轭轮软轰轱轲轳轴轵轶轷轸轹轺轻轼载轾轿辀辁辂较辄辅辆辇辈辉辊辋辌辍辎辏辐辑辒输辔辕辖辗辘辙辚辞辟辩辫边辽达迁过迈'
    + '运还这进远违连迟迩迳迹适选逊递逦逻遗遥邓邝邬邮邹邺邻郁郏郐郑郓郦郧郸酂酝酦酱酽酾酿醖采释里鉴銮錾钅钆钇针钉钊钋钌钍钎钏钐'
    + '钑钒钓钔钕钖钗钘钙钚钛钜钝钞钟钠钡钢钣钤钥钦钧钨钩钪钫钬钭钮钯钰钱钲钳钴钵钶钷钸钹钺钻钼钽钾钿铀铁铂铃铄铅铆铇铈铉铊铋铌'
    + '铍铎铏铐铑铒铓铔铕铖铗铘铙铚铛铜铝铞铟铠铡铢铣铤铥铦铧铨铩铪铫铬铭铮铯铰铱铲铳铴铵银铷铸铹铺铻铼铽链铿销锁锂锃锄锅锆锇锈'
    + '锉锊锋锌锍锎锏锐锑锒锓锔锕锖锗锘错锚锛锜锝锞锟锠锡锢锣锤锥锦锧锨锩锪锫锬锭键锯锰锱锲锳锴锵锶锷锸锹锺锻锼锽锾锿镀镁镂镃镄'
    + '镅镆镇镈镉镊镋镌镍镎镏镐镑镒镓镔镕镖镗镘镙镚镛镜镝镞镟镠镡镢镣镤镥镦镧镨镩镪镫镬镭镮镯镰镱镲镳镴镵镶长门闩闪闫闬闭问闯闰'
    + '闱闲闳间闵闶闷闸闹闺闻闼闽闾闿阀阁阂阃阄阅阆阇阈阉阊阋阌阍阎阏阐阑阒阓阔阕阖阗阘阙阚阛队阳阴阵阶际陆陇陈陉陕陦陧陨险随隐'
    + '隶隽难雇雏雠雳雾霁霉霡霭靓靔静靥鞑鞒鞯鞲韦韧韨韩韪韫韬韵页顶顷顸项顺须顼顽顾顿颀颁颂颃预颅领颇颈颉颊颋颌颍颎颏颐频颒颓颔'
    + '颕颖颗题颙颚颛颜额颞颟颠颡颢颣颤颥颦颧风飏飐飑飒飓飔飕飖飗飘飙飚飞飨餍饣饤饥饦饧饨饩饪饫饬饭饮饯饰饱饲饳饴饵饶饷饸饹饺饻'
    + '饼饽饾饿馀馁馂馃馄馅馆馇馈馉馊馋馌馍馎馏馐馑馒馓馔馕马驭驮驯驰驱驲驳驴驵驶驷驸驹驺驻驼驽驾驿骀骁骂骃骄骅骆骇骈骉骊骋验骍'
    + '骎骏骐骑骒骓骔骕骖骗骘骙骚骛骜骝骞骟骠骡骢骣骤骥骦骧髅髋髌鬓鬶魇魉鱼鱽鱾鱿鲀鲁鲂鲃鲄鲅鲆鲇鲈鲉鲊鲋鲌鲍鲎鲏鲐鲑鲒鲓鲔鲕鲖'
    + '鲗鲘鲙鲚鲛鲜鲝鲞鲟鲠鲡鲢鲣鲤鲥鲦鲧鲨鲩鲪鲫鲬鲭鲮鲯鲰鲱鲲鲳鲴鲵鲶鲷鲸鲹鲺鲻鲼鲽鲾鲿鳀鳁鳂鳃鳄鳅鳆鳇鳈鳉鳊鳋鳌鳍鳎鳏鳐鳑鳒'
    + '鳓鳔鳕鳖鳗鳘鳙鳚鳛鳜鳝鳞鳟鳠鳡鳢鳣鳤鸟鸠鸡鸢鸣鸤鸥鸦鸧鸨鸩鸪鸫鸬鸭鸮鸯鸰鸱鸲鸳鸴鸵鸶鸷鸸鸹鸺鸻鸼鸽鸾鸿鹀鹁鹂鹃鹄鹅鹆鹇鹈'
    + '鹉鹊鹋鹌鹍鹎鹏鹐鹑鹒鹓鹔鹕鹖鹗鹘鹙鹚鹛鹜鹝鹞鹟鹠鹡鹢鹣鹤鹥鹦鹧鹨鹩鹪鹫鹬鹭鹮鹯鹰鹱鹲鹳鹴鹾麦麸麹麺麽黄黉黡黩黪黾鼋鼌鼍鼹'
    + '齐齑齿龀龁龂龃龄龅龆龇龈龉龊龋龌龙龚龛龟';

const S2T_DST =
    '萬與醜專業叢東絲丟兩嚴喪個豐臨爲麗舉麼義烏樂喬習鄉書買亂爭於虧雲亙亞產畝親褻嚲億僅僕從侖倉儀們價衆優夥會傴傘偉傳俥俔傷倀'
    + '倫傖僞佇體餘傭僉俠侶僥偵側僑儈儕儂儘俁儔儼倆儷倈儉債傾傯僂僨償儎儻儐儲儺兒兌兗黨蘭關興茲養獸囅內岡冊寫軍農馮衝決況凍淨悽'
    + '準涼減湊凜幾鳳鳧憑凱兇擊鑿芻劃劉則剛創刪別剗剄剎劊㓨劌剴劑剮劍剝劇勸辦務勱動勵勁勞勢勳勩勻匭匱區醫華協單賣佔盧滷臥衛卻巹'
    + '廠廳歷厲壓厭厙龎廁釐廂厴廈廚廄廝縣叄參靉靆雙發變敘疊臺葉號嘆嘰籲喫後嚇呂嗎噸聽啓吳吶嘸囈嘔嚦唄員咼嗆嗚詠嚨嚀噝吒諮鹹響啞'
    + '噠嘵嗶噦譁噲嚌噥喲脣嘜嗊嘮啢嗩喚嘖嗇囀齧嘓囉嘽嘯噴嘍嚳囁噯噓嚶囑嚕囂團園囪圍圇國圖圓聖壙場壞塊堅壇壢壩塢墳墜壟壠壚壘墾堊'
    + '墊埡墶壋塏堖塒壎堝塹墮壪牆壯聲殼壺壼處備復夠頭誇夾奪奩奐奮獎奧妝婦媽嫵嫗嬀姍奼婁婭嬈嬌孌娛媧嫺嫿嬰嬋嬸媼嬃嬡嬪嬙嬤孫學孿'
    + '寧寶實寵審憲宮寬賓寢對尋導壽將爾塵嘗堯尷屍盡層屓屜屆屬屢屨嶼歲豈嶇崗峴嵐島巖嶺嶽崬巋嶨嶧峽嶢嶠崢巒峯嶗崍嶮嶄嶸嶔嶁巔鞏巰'
    + '幣帥師幃帳簾幟帶幀幫幬幘幗冪幹並廣莊慶牀廬廡庫應廟龐廢廎廩開異棄弒張彌弳彎彈強歸當錄彠彥彲徹徵徑徠憶懺憂愾懷態慫憮慪悵愴'
    + '憐總懟懌戀恆懇惡慟懨愷惻惱惲悅愨懸慳悞憫驚懼慘懲憊愜慚憚慣慍憤憒願懾憖懣懶懍戇戔戲戧戰戩戱戶撲託執擴捫掃揚擾撫拋摶摳掄搶'
    + '護報擔擬攏揀擁攔擰撥擇掛摯攣掗撾撻挾撓擋撟掙擠揮撏挩撈損撿換搗據擄摑擲撣摻摜攬搵撳攙擱摟揯攪攜攝攄擺搖擯攤攖撐攆擷擼攛㩵'
    + '擻攢敵敓斂斆數齋斕鬥斬斷無舊時曠暘曇暱晝曨顯晉曬曉曄暈暉暫曖術樸機殺雜權槓條來楊榪傑極構樅樞棗櫪梘棖槍楓梟櫃檸檉梔柵標棧'
    + '櫛櫳棟櫨櫟欄樹棲慄樣欒椏橈楨檔榿橋樺檜槳樁樳夢檮棶槤檢梲欞槨槼櫝槧槶欏樿橢槮樓欖榲櫬櫚櫸樧檟檻檳櫧橫檣櫻櫫櫥櫓櫞檁歡歟歐'
    + '殲歿殤殘殞殮殫殯毆毀轂畢斃氈毿氌氣氫氬氳匯漢湯洶澐溝沒灃漚瀝淪滄渢潙滬濘淚澩瀧瀘濼瀉潑澤涇潔灑窪浹淺漿澆湞溮濁測澮濟瀏滻'
    + '渾滸濃潯濜塗湧涗濤澇淶漣潿渦溳渙滌潤澗漲澀澱淵淥漬瀆漸澠漁瀋滲溫遊灣溼濚潰濺漵漊潷滾滯灩灄滿瀅濾濫灤濱灘澦瀠瀟瀲濰潛瀦瀂'
    + '瀾瀨瀕灝滅燈靈竈災燦煬爐燉煒熗點煉熾爍爛烴燭煙煩燒燁燴燙燼熱煥燜燾熅燻愛爺牘犛牽犧犢狀獷獁猶狽獮獰獨狹獅獪猙獄猻獫獵獼玀'
    + '豬貓蝟獻獺璣璵瑒瑪瑋環現瑲璽琺瓏璫琿璡璉瑣瓊瑤璦璸瓔瓚甕甌電畫暢疇癤療瘧癘瘍癧瘲瘡瘋皰痾癰痙癢瘂癆瘓癇癡癉瘮瘞瘻癟癱癮癭'
    + '癩癬癲皁皚皺皸盞鹽監蓋盜盤瞘眥矓睜睞瞼瞶瞞矚矯磯礬礦碭碼磚硨硯碸礪礱礫礎硜碩硤磽磑礄確磠礆礙磧磣鹼禮禡禕禰禎禱禍稟祿禪離'
    + '禿稈種祕積稱穢穠穭稅穌穩穡穭窮竊竅窵窯竄窩窺竇窶豎競篤筍筆筧箋籠籩築篳篩簹箏籌篔籤篠簡籙簀篋籜籮簞簫簣簍籃籛籬籪籟糴類秈'
    + '糶糲粵糞糧糉糝餱餈緊縶縕緪糹糾紆紅紂纖紇約級紈纊紀紉緯紜紘純紕紗綱納紝縱綸紛紙紋紡紵紖紐紓線紺紲紱練組紳細織終縐絆紼絀紹'
    + '繹經紿綁絨結絝繞絰絎繪給絢絳絡絕絞統綆綃絹繡綌綏絛繼綈績緒綾緓續綺緋綽鞝緄繩維綿綬繃綢綯綹綣綜綻綰綠綴緇緙緗緘緬纜緹緲緝'
    + '縕繢緦綞緞緶線緱縋緩締縷編緡緣縉縛縟縝縫縗縞纏縭縊縑繽縹縵縲纓縮繆繅纈繚繕繒繮繾繰繯繳纘罌網羅罰罷羆羈羥羨羣翹翽翬耮耬聳'
    + '恥聶聾職聹聯聵聰肅腸膚骯餚腎腫脹脅膽勝朧腖臚脛膠脈膾髒臍腦膿臠腳脫腡臉臘醃膕齶膩靦膃騰臏羶臢輿艤艦艙艫艱豔藝節羋薌蕪蘆蓯'
    + '葦藶莧萇蒼苧蘇薴蘋範莖蘢蔦塋煢繭荊薦薘莢蕘蓽萴蕎薈薺蕩榮葷滎犖熒蕁藎蓀蔭蕒葒葤藥蒞萊蓮蒔萵薟獲蕕瑩鶯蓴蘀蘿螢營縈蕭薩蔥蒕'
    + '蕆蕢蔣蔞醟藍薊蘺蕷鎣驀虆薔蘞藺藹薀蘄蘊藪蘚蘊櫱虜慮虛蟲虯蟣蝨雖蝦蠆蝕蟻螞蠁蠶蠔蜆蠱蠣蟶蠻蟄蛺蟯螄蠐蛻蝸蠟蠅蟈蟬蠍螻蠑螿蟎'
    + '蠨釁銜補襯袞襖嫋褘襪襲襏裝襠褌褳襝褲襉褸襤襴見觀覎規覓視覘覽覺覬覡覿覥覦覯覲覷觴觸觶誾讋譽謄訁計訂訃認譏訐訌討讓訕訖託訓'
    + '議訊記訒講諱謳詎訝訥許訛論訩訟諷設訪訣證詁訶評詛識詗詐訴診詆謅詞詘詔詖譯詒誆誄試詿詩詰詼誠誅詵話誕詬詮詭詢詣諍該詳詫諢詡'
    + '譸誡誣語誚誤誥誘誨誑說誦誒請諸諏諾讀諑誹課諉諛誰諗調諂諒諄誶談讅誼謀諶諜謊諫諧謔謁謂諤諭諼讒諮諳諺諦謎諞諝謨讜謖謝謠謗諡'
    + '謙謐謹謾謫譾謬譚譖譙讕譜譎讞譴譫讖豶貝貞負貟貢財責賢敗賬貨質販貪貧貶購貯貫貳賤賁貰貼貴貺貸貿費賀貽賊贄賈賄貲賃賂贓資賅贐'
    + '賕賑賚賒賦賭齎贖賞賜贔賙賡賠賧賴賵贅賻賺賽賾贗贊贇贈贍贏贛赬趙趕趨趲躉躍蹌蹠躒踐躂蹺蹕躚躋躊蹤躓躑躡蹣躕躥躪躦軀轀車軋軌'
    + '軒軑軔轉軛輪軟轟軲軻轤軸軹軼軤軫轢軺輕軾載輊轎輈輇輅較輒輔輛輦輩輝輥輞輬輟輜輳輻輯轀輸轡轅轄輾轆轍轔辭闢辯辮邊遼達遷過邁'
    + '運還這進遠違連遲邇逕跡適選遜遞邐邏遺遙鄧鄺鄔郵鄒鄴鄰鬱郟鄶鄭鄆酈鄖鄲酇醞醱醬釅釃釀醞採釋裏鑑鑾鏨釒釓釔針釘釗釙釕釷釺釧釤'
    + '鈒釩釣鍆釹鍚釵鈃鈣鈈鈦鉅鈍鈔鍾鈉鋇鋼鈑鈐鑰欽鈞鎢鉤鈧鈁鈥鈄鈕鈀鈺錢鉦鉗鈷鉢鈳鉕鈽鈸鉞鑽鉬鉭鉀鈿鈾鐵鉑鈴鑠鉛鉚鉋鈰鉉鉈鉍鈮'
    + '鈹鐸鉶銬銠鉺鋩錏銪鋮鋏鋣鐃銍鐺銅鋁銱銦鎧鍘銖銑鋌銩銛鏵銓鎩鉿銚鉻銘錚銫鉸銥鏟銃鐋銨銀銣鑄鐒鋪鋙錸鋱鏈鏗銷鎖鋰鋥鋤鍋鋯鋨鏽'
    + '銼鋝鋒鋅鋶鐦鐧銳銻鋃鋟鋦錒錆鍺鍩錯錨錛錡鍀錁錕錩錫錮鑼錘錐錦鑕鍁錈鍃錇錟錠鍵鋸錳錙鍥鍈鍇鏘鍶鍔鍤鍬鍾鍛鎪鍠鍰鎄鍍鎂鏤鎡鐨'
    + '鎇鏌鎮鎛鎘鑷钂鐫鎳鎿鎦鎬鎊鎰鎵鑌鎔鏢鏜鏝鏍鏰鏞鏡鏑鏃鏇鏐鐔钁鐐鏷鑥鐓鑭鐠鑹鏹鐙鑊鐳鐶鐲鐮鐿鑔鑣鑞鑱鑲長門閂閃閆閈閉問闖閏'
    + '闈閒閎間閔閌悶閘鬧閨聞闥閩閭闓閥閣閡閫鬮閱閬闍閾閹閶鬩閿閽閻閼闡闌闃闠闊闋闔闐闒闕闞闤隊陽陰陣階際陸隴陳陘陝隯隉隕險隨隱'
    + '隸雋難僱雛讎靂霧霽黴霢靄靚靝靜靨韃鞽韉韝韋韌韍韓韙韞韜韻頁頂頃頇項順須頊頑顧頓頎頒頌頏預顱領頗頸頡頰頲頜潁熲頦頤頻頮頹頷'
    + '頴穎顆題顒顎顓顏額顳顢顛顙顥纇顫顬顰顴風颺颭颮颯颶颸颼颻飀飄飆飈飛饗饜飠飣飢飥餳飩餼飪飫飭飯飲餞飾飽飼飿飴餌饒餉餄餎餃餏'
    + '餅餑餖餓餘餒餕餜餛餡館餷饋餶餿饞饁饃餺餾饈饉饅饊饌饢馬馭馱馴馳驅馹駁驢駔駛駟駙駒騶駐駝駑駕驛駘驍罵駰驕驊駱駭駢驫驪騁驗騂'
    + '駸駿騏騎騍騅騌驌驂騙騭騤騷騖驁騮騫騸驃騾驄驏驟驥驦驤髏髖髕鬢鬹魘魎魚魛魢魷魨魯魴䰾魺鮁鮃鮎鱸鮋鮓鮒鮊鮑鱟鮍鮐鮭鮚鮳鮪鮞鮦'
    + '鰂鮜鱠鱭鮫鮮鮺鯗鱘鯁鱺鰱鰹鯉鰣鰷鯀鯊鯇鮶鯽鯒鯖鯪鯕鯫鯡鯤鯧鯝鯢鯰鯛鯨鰺鯴鯔鱝鰈鰏鱨鯷鰮鰃鰓鱷鰍鰒鰉鰁鱂鯿鰠鰲鰭鰨鰥鰩鰟鰜'
    + '鰳鰾鱈鱉鰻鰵鱅䲁鰼鱖鱔鱗鱒鱯鱤鱧鱣䲘鳥鳩雞鳶鳴鳲鷗鴉鶬鴇鴆鴣鶇鸕鴨鴞鴦鴒鴟鴝鴛鷽鴕鷥鷙鴯鴰鵂鴴鵃鴿鸞鴻鵐鵓鸝鵑鵠鵝鵒鷳鵜'
    + '鵡鵲鶓鵪鵾鵯鵬鵮鶉鶊鵷鷫鶘鶡鶚鶻鶖鷀鶥鶩鷊鷂鶲鶹鶺鷁鶼鶴鷖鸚鷓鷚鷯鷦鷲鷸鷺䴉鸇鷹鸌鸏鸛鸘鹺麥麩麴麪麼黃黌黶黷黲黽黿鼂鼉鼴'
    + '齊齏齒齔齕齗齟齡齙齠齜齦齬齪齲齷龍龔龕龜';

/* 词级修正表：逐字转换在这几处会「字形对、用词不对」。
 * 字符映射分不清词义，只能事后按词替换。长词优先，避免短词先命中。 */
const HANT_WORD_FIXES = [
  ['登錄', '登入'],        // 登录 → 登入（「登錄」在台湾指录音/记录）
  ['賬戶', '帳戶'],        // 大陆「账户」，台湾「帳戶」
  ['賬號', '帳號'],
  ['信息', '資訊'],
  ['默認', '預設'],
  ['加載', '載入'],
  ['緩存', '快取'],
  ['服務器', '伺服器'],
  ['軟件', '軟體'],
  ['網絡', '網路'],
  ['視頻', '影片'],
  ['打印', '列印'],
  ['文件夾', '資料夾'],
  ['創建', '建立'],
  ['用戶', '使用者'],
];

/** 简体 → 繁体。先逐字查表，再做词级修正（查不到的字符原样保留） */
function toTraditional(text) {
  const s = String(text || '');
  if (!s) return '';
  let out = '';
  for (let i = 0; i < s.length; i++) {
    const ch = s[i];
    const idx = S2T_SRC.indexOf(ch);
    out += idx >= 0 ? S2T_DST[idx] : ch;
  }
  for (let i = 0; i < HANT_WORD_FIXES.length; i++) {
    out = out.split(HANT_WORD_FIXES[i][0]).join(HANT_WORD_FIXES[i][1]);
  }
  return out;
}


/** 个人通知的键前缀：notif:u:<账户>:… 或 notif:d:<设备 id>:… */
const NOTIF_PREFIX = 'notif:';
const NOTIF_ACCOUNT_PREFIX = NOTIF_PREFIX + 'u:';
const NOTIF_DEVICE_PREFIX = NOTIF_PREFIX + 'd:';
/** 每个人最多保留多少条个人通知 */
const NOTIF_MAX_KEEP = 100;

/** 工单里的回复 / 通知，正文长度限制 */
const REPLY_MAX = 1000;
const REPLY_MIN = 1;

/* ---------------- 同 IP 注册策略 ---------------- */

/** 读取当前策略：blockSameIp = 关闭同 IP 重复注册 */
async function handleAdminSignupPolicyGet(env, request) {
  const guard = await requireAdmin(env, request);
  if (guard.error) return guard.error;
  let blockSameIp = false;
  try { blockSameIp = (await env.USERS.get(SIGNUP_BLOCK_KEY)) === '1'; } catch { /* 读不到按关 */ }
  return json({ ok: true, blockSameIp });
}

/** 设置策略 */
async function handleAdminSignupPolicySet(env, request) {
  const guard = await requireAdmin(env, request);
  if (guard.error) return guard.error;
  const body = await readJson(request);
  const on = body.blockSameIp !== false;
  try {
    if (on) await env.USERS.put(SIGNUP_BLOCK_KEY, '1');
    else await env.USERS.delete(SIGNUP_BLOCK_KEY);
  } catch {
    return json({ ok: false, message: '保存失败，请稍后再试' }, 500);
  }
  return json({ ok: true, blockSameIp: on, message: on ? '已禁止同一网络重复注册' : '已允许同一网络重复注册' });
}

/* ========================== 账户警告 ========================== */

/** 警告在 KV 里的键前缀：warn:<账户>:<15 位时间戳>-<随机> */
const WARN_PREFIX = 'warn:';
/** 某账户「已看到警告」的时间戳：warnseen:<账户> */
const WARN_SEEN_PREFIX = 'warnseen:';
/** 每个账户最多保留多少条警告 */
const WARN_MAX_KEEP = 20;
/** 警告内容的长度限制（内容由管理员自己填） */
const WARN_TEXT_MAX = 500;
const WARN_TEXT_MIN = 1;

/**
 * 管理员与试用账户的账户名 / 密码全部来自 Cloudflare 密钥，
 * 不写死在代码里 —— 否则会随公开仓库一起泄露。
 */
const adminUsername = (env) => String(env.ADMIN_USERNAME || '').trim().toLowerCase();
const adminEmail = (env) => String(env.ADMIN_EMAIL || '').trim().toLowerCase();
const trialUsername = (env) => String(env.TRIAL_ACCOUNT || '').trim().toLowerCase();

/** 32 位随机字母数字（大小写混合），区分大小写 */
function randomAlnum(n = RECOVER_RAND_LEN) {
  const chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';
  const hex = randomHex(n + 16);
  let out = '';
  for (let i = 0; i + 1 < hex.length && out.length < n; i += 2) {
    out += chars[parseInt(hex.substr(i, 2), 16) % chars.length];
  }
  return out;
}

/**
 * 生成恢复代码：
 *   key--<用户名哈希>:<密码哈希>--<32位随机>
 *
 * ⚠️ 早先的版本把**用户名和密码明文**写在代码里，等于一张写着密码的纸条。
 * 谁看到这串代码就等于知道了密码（同学、截图、剪贴板历史都能看到）。
 * 现在两段都只是哈希：
 *   · 用户名哈希 = SHA-256(小写用户名)，用来定位账户，无法反推用户名
 *   · 密码哈希   = 与 user.hash 同一套 PBKDF2（同 salt），可直接比对
 * 所以「拿着代码能验证身份」，但「看到代码不知道密码」。
 *
 * 分段哈希前先加固定前缀，避免和别的哈希撞车。
 */
async function sha256Hex(text) {
  const buf = await crypto.subtle.digest('SHA-256', enc.encode(String(text)));
  return bytesToHex(new Uint8Array(buf));
}

/** 用户名 → 恢复代码里的第一段（不可反推） */
async function recoveryUserTag(username) {
  return (await sha256Hex('recover-user:' + String(username || '').toLowerCase())).slice(0, 32);
}

/** 生成恢复代码。不再需要明文密码 —— 直接复用账户已有的 PBKDF2 哈希 */
async function makeRecoveryCode(user, plainPassword) {
  const uTag = await recoveryUserTag(user && user.username);
  // 优先用账户上现成的哈希；没有哈希（极少数旧数据）才现算一次
  let pHash = (user && user.hash) || '';
  if (!pHash && plainPassword && user && user.salt) {
    pHash = await hashPassword(plainPassword, user.salt);
  }
  if (!pHash) pHash = await sha256Hex('recover-empty:' + randomAlnum(32));
  return 'key--' + uTag + ':' + pHash + '--' + randomAlnum(RECOVER_RAND_LEN);
}

/**
 * 解析恢复代码：切成「用户名哈希」和「密码哈希」两段。
 * 两段都是定长十六进制，不含冒号，切分很安全。
 */
function parseRecoveryCode(code) {
  const m = String(code || '').trim().match(/^key--([0-9a-f]{32}):([0-9a-f]{8,128})--([A-Za-z0-9]{32})$/i);
  if (!m) return null;
  return { userTag: m[1].toLowerCase(), passHash: m[2].toLowerCase(), rand: m[3] };
}

/**
 * 拿恢复代码去核对账户。
 * 比对两件事：①代码里的用户名哈希是否对得上这个账户；②密码哈希是否一致。
 * 都是定长字符串比较，用 timingSafeEqual 防时序侧信道。
 */
async function verifyRecoveryCode(user, parsed) {
  if (!user || !parsed) return false;
  const expectTag = await recoveryUserTag(user.username);
  if (!timingSafeEqual(parsed.userTag, expectTag)) return false;
  const stored = String(user.hash || '').toLowerCase();
  if (!stored) return false;
  // 两边长度必须一致才能常数时间比较
  if (parsed.passHash.length !== stored.length) return false;
  return timingSafeEqual(parsed.passHash, stored);
}

/** 按恢复代码里的用户名哈希反查账户（遍历用户名哈希表，不暴露明文） */
async function findUserByRecoveryTag(env, userTag) {
  let keys = [];
  try {
    const r = await env.USERS.list({ prefix: 'user:', limit: 200 });
    keys = (r && r.keys) || [];
  } catch {
    return null;
  }
  for (const k of keys) {
    let u = null;
    try { u = await env.USERS.get(k.name, 'json'); } catch { u = null; }
    if (!u || !u.username) continue;
    if ((await recoveryUserTag(u.username)) === userTag) return u;
  }
  return null;
}

/** 换一个新密码：更新哈希、重置恢复代码、踢掉所有会话 */
async function applyNewPassword(env, user, newPassword) {
  user.salt = randomHex(16);
  user.hash = await hashPassword(newPassword, user.salt);
  user.recoveryCode = await makeRecoveryCode(user, newPassword);
  user.passwordChangedAt = Date.now();
  await putUser(env, user);
  return await deleteUserSessions(env, user.username, null);
}

/** 不允许注册的名字（含运行时的管理员 / 试用账户名） */
function reservedNames(env) {
  const set = new Set(RESERVED);
  const a = adminUsername(env);
  const t = trialUsername(env);
  if (a) set.add(a);
  if (t) set.add(t);
  return set;
}

/** 试用账户天数（未激活账户的倒计时） */
const TRIAL_DAYS = 7;


/* ========================== 工具函数 ========================== */

const enc = new TextEncoder();

function json(data, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      'content-type': 'application/json; charset=utf-8',
      'cache-control': 'no-store',
      ...extraHeaders,
    },
  });
}

function randomHex(bytes = 32) {
  const buf = new Uint8Array(bytes);
  crypto.getRandomValues(buf);
  return [...buf].map((b) => b.toString(16).padStart(2, '0')).join('');
}

function bytesToHex(bytes) {
  return [...bytes].map((b) => b.toString(16).padStart(2, '0')).join('');
}

function hexToBytes(hex) {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.substr(i * 2, 2), 16);
  return out;
}

/** 常数时间比较，避免计时攻击 */
function timingSafeEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

/** PBKDF2-SHA256 口令哈希 */
async function hashPassword(password, saltHex) {
  const key = await crypto.subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, [
    'deriveBits',
  ]);
  const bits = await crypto.subtle.deriveBits(
    {
      name: 'PBKDF2',
      salt: hexToBytes(saltHex),
      iterations: PBKDF2_ITERATIONS,
      hash: 'SHA-256',
    },
    key,
    256
  );
  return bytesToHex(new Uint8Array(bits));
}

/** HMAC-SHA256 签名，用于无状态票据 */
async function hmac(secret, message) {
  const key = await crypto.subtle.importKey(
    'raw',
    enc.encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );
  const sig = await crypto.subtle.sign('HMAC', key, enc.encode(message));
  return bytesToHex(new Uint8Array(sig));
}

/* ========================== 邮箱校验 ========================== */

/**
 * 校验邮箱：格式正确 + 后缀在白名单内。
 * 返回 { ok: true, email } 或 { ok: false, message }
 */
function validateEmail(raw) {
  const email = String(raw || '').trim().toLowerCase();

  if (!email) return { ok: false, message: '请输入邮箱' };

  // 基本格式：本地部分@域名，域名含至少一个点
  const m = email.match(/^([a-z0-9._%+-]+)@([a-z0-9-]+(\.[a-z0-9-]+)+)$/);
  if (!m) return { ok: false, message: '邮箱格式不正确' };

  const local = m[1];
  const domain = m[2];

  if (local.length > 64 || email.length > 254) {
    return { ok: false, message: '邮箱长度超出限制' };
  }
  if (local.startsWith('.') || local.endsWith('.') || local.includes('..')) {
    return { ok: false, message: '邮箱格式不正确' };
  }

  // 后缀白名单
  const matched = ALLOWED_SUFFIXES.some((s) => domain.endsWith(s));
  if (!matched) {
    return {
      ok: false,
      message: `暂不支持该邮箱，仅支持 ${ALLOWED_SUFFIXES.join(' / ')} 结尾的邮箱`,
    };
  }

  return { ok: true, email };
}

/* ========================== 人机验证 ========================== */

/**
 * 签发算术题票据（无状态，答案签名在里面）。
 * 未配置 TURNSTILE_SECRET 时使用。
 */
async function issueCaptcha(env) {
  const a = 2 + Math.floor(Math.random() * 8);
  const b = 2 + Math.floor(Math.random() * 8);
  const op = Math.random() < 0.5 ? '+' : '×';
  const answer = op === '+' ? a + b : a * b;
  const exp = Date.now() + CAPTCHA_TTL * 1000;
  const payload = `${answer}.${exp}`;
  const sig = await hmac(env.SESSION_SECRET, 'captcha:' + payload);
  return {
    id: `${payload}.${sig}`,
    question: `${a} ${op} ${b} = ?`,
  };
}

/**
 * 校验算术题票据（**一次性**）。
 *
 * 早先的实现是纯无状态签名：只要签名对、没过期就算通过，
 * 同一个验证码能被无限次重放 —— 攻击者解一次题就能绕过人机验证
 * 做密码爆破。现在加了一道 nonce：验证通过后把签名写进 KV，
 * 同一个票据第二次来直接判失败；TTL 跟着验证码过期时间走，自动清理。
 */
async function verifyCaptcha(env, id, answer) {
  if (!id || !answer) return false;
  const parts = String(id).split('.');
  if (parts.length !== 3) return false;
  const [expected, exp, sig] = parts;

  const payload = `${expected}.${exp}`;
  const good = await hmac(env.SESSION_SECRET, 'captcha:' + payload);
  if (!timingSafeEqual(sig, good)) return false;
  if (Date.now() > Number(exp)) return false;
  if (!timingSafeEqual(String(answer).trim(), expected)) return false;

  // 答案对了 —— 但还要确认这张票没用过
  const usedKey = CAPTCHA_USED_PREFIX + sig;
  try {
    const used = await env.USERS.get(usedKey);
    if (used) return false;              // 已经用过，拒绝重放
    // 记下「已用」，过期时间与票据一致（最少留 60 秒，KV 要求 TTL >= 60）
    const ttl = Math.max(60, Math.ceil((Number(exp) - Date.now()) / 1000));
    await env.USERS.put(usedKey, '1', { expirationTtl: ttl });
  } catch {
    // KV 出错时**放行**：宁可让验证码少一次防护，也不能把正常用户卡死。
    // 这种情况下账号级锁定和密码错误计数仍然是生效的。
  }
  return true;
}

/** 校验 Turnstile（配置了密钥时使用） */
async function verifyTurnstile(env, token, ip) {
  if (!env.TURNSTILE_SECRET) return null; // 未配置 → 不走这条路
  if (!token) return false;
  try {
    const body = new FormData();
    body.append('secret', env.TURNSTILE_SECRET);
    body.append('response', token);
    if (ip) body.append('remoteip', ip);
    const r = await fetch('https://challenges.cloudflare.com/turnstile/v0/siteverify', {
      method: 'POST',
      body,
    });
    const j = await r.json();
    return j.success === true;
  } catch {
    return false;
  }
}

/**
 * 统一的人机验证入口。
 * 配置了 Turnstile 就必须过 Turnstile；否则过算术题。
 */
async function checkHuman(env, payload, ip) {
  if (env.TURNSTILE_SECRET) {
    const ok = await verifyTurnstile(env, payload.turnstileToken, ip);
    return ok ? { ok: true } : { ok: false, message: '人机验证未通过，请重试' };
  }
  const ok = await verifyCaptcha(env, payload.captchaId, payload.captchaAnswer);
  return ok ? { ok: true } : { ok: false, message: '人机验证答案不正确' };
}

/* ========================== 账号 ========================== */

async function getUser(env, account) {
  const key = 'user:' + String(account || '').trim().toLowerCase();
  return await env.USERS.get(key, 'json');
}

async function putUser(env, user) {
  await env.USERS.put('user:' + user.username, JSON.stringify(user));
  if (user.email) await env.USERS.put('email:' + user.email, user.username);
}

/* ---------------- 账户偏好（跨设备同步用，目前只有亮/暗色主题） ----------------
 * 单独用一个 pref:<用户名> 键，绝不改动 user: 记录 ——
 * 这样写偏好永远碰不到密码、邮箱、权限这些字段。
 */
function prefKey(username) {
  return 'pref:' + String(username || '').trim().toLowerCase();
}

async function getPref(env, username) {
  const key = prefKey(username);
  if (key === 'pref:') return null;
  const raw = await env.USERS.get(key, 'json');
  return raw && typeof raw === 'object' ? raw : null;
}

async function putPref(env, username, patch) {
  const key = prefKey(username);
  if (key === 'pref:') return null;
  const cur = (await env.USERS.get(key, 'json')) || {};
  const next = Object.assign({}, cur, patch || {}, { at: Date.now() });
  await env.USERS.put(key, JSON.stringify(next));
  return next;
}

/* ---------------- 二次验证（2FA）开关 ----------------
 * 判定的是「新设备登录时要不要再验一次身份」。
 * 偏好里没写过这个字段（老账户）按开着处理 —— 默认严格，用户自己关。
 * 关闭后，任何设备输对密码就能直接登录。
 */
function twofaEnabled(pref) {
  if (!pref || typeof pref !== 'object') return true;
  return pref.twofa !== false;
}

/** 按账号名或邮箱找到用户 */
async function findByLogin(env, account) {
  const a = String(account || '').trim().toLowerCase();
  if (!a) return null;
  let u = await env.USERS.get('user:' + a, 'json');
  if (u) return u;
  const username = await env.USERS.get('email:' + a);
  if (username) u = await env.USERS.get('user:' + username, 'json');
  return u || null;
}

/**
 * 权限层级。
 *   super —— 主管理员（admin 本人），权限最高
 *   sub   —— 副管理员，由主管理员设置
 *   user  —— 普通用户
 *
 * 兼容早期数据：只有 admin 会带 isAdmin:true 而没有 role，一律按主管理员处理。
 */
function roleOf(user) {
  if (!user) return 'guest';
  if (user.role === 'super') return 'super';
  if (user.role === 'sub') return 'sub';
  if (user.isAdmin) return 'super';
  return 'user';
}

const isAdminRole = (r) => r === 'super' || r === 'sub';

/**
 * 能不能对该账户做管理操作（激活 / 取消激活 / 续期 / 封禁 / 解封）。
 *   - 主管理员账户永远不可被操作（连主管理员自己也不行）；
 *   - 副管理员只能操作普通用户，不能碰任何管理员账户；
 *   - 主管理员可以操作普通用户和副管理员。
 */
function canManageAccount(actor, target) {
  const ar = roleOf(actor);
  if (!isAdminRole(ar)) {
    return { ok: false, res: json({ ok: false, message: '无权访问，仅管理员可用' }, 403) };
  }
  if (!target) return { ok: false, res: json({ ok: false, message: '账户不存在' }, 404) };

  const tr = roleOf(target);
  if (tr === 'super') {
    return { ok: false, res: json({ ok: false, message: '主管理员账户不可被操作' }, 403) };
  }
  if (ar === 'sub' && tr !== 'user') {
    return { ok: false, res: json({ ok: false, message: '副管理员不能操作管理员账户' }, 403) };
  }
  return { ok: true };
}

/**
 * 封禁状态：支持「起止时间」。
 *
 *   banUntil 为空  → 永久封禁
 *   banFrom 在未来 → 还没开始，暂时不受影响
 *   过了 banUntil  → 自动解封（不需要管理员手动操作）
 *
 * 用「时间点」而不是定时任务：安卓上没有 cron，Worker 也没有常驻进程，
 * 所以每次请求现算，到点自然失效。
 */
/** 把时间戳格式化成「MM-DD HH:MM」（Worker 里没有本地化工具，手写） */
function fmtShortTime(ts) {
  if (!ts) return '—';
  const d = new Date(Number(ts));
  const p2 = (x) => (x < 10 ? '0' + x : '' + x);
  return p2(d.getUTCMonth() + 1) + '-' + p2(d.getUTCDate()) + ' ' + p2(d.getUTCHours()) + ':' + p2(d.getUTCMinutes()) + ' UTC';
}

function banState(user, now) {
  const t = Number(now) || Date.now();
  if (!user || !user.banned) return { banned: false };
  const from = Number(user.banFrom) || 0;
  const until = Number(user.banUntil) || 0;
  if (until && t >= until) return { banned: false, expired: true, until };
  if (from && t < from) return { banned: false, pending: true, from, startsInMs: from - t };
  return {
    banned: true,
    from: from || null,
    until: until || null,
    remainingMs: until ? Math.max(0, until - t) : null,
    permanent: !until,
  };
}

/* ========================== VPN / 代理检测 ==========================
 * Cloudflare 会在 request.cf 里给出客户端 IP 的 ASN 与运营商名，据此判断
 * 这条线路是不是机房 / 代理：命中 ASN 黑名单，或运营商名里带 VPN / Proxy /
 * Hosting 等关键词，都算代理。可选再叠加第三方 IP 情报接口。
 *
 * 用环境变量 VPN_BLOCK 控制：默认开启；设为 off / false / 0 则整体关闭。
 * VPN_BLOCK_CF_WARP=on 时把 Cloudflare WARP(AS13335) 也算作代理（默认不算，
 * 因为 1.1.1.1 这类加速器正常用户很多，误封代价太大）。
 */
const PROXY_BLOCK_MSG =
  'You are blocked!\n检测到VPN或代理，您的账户已被封停，现在请立刻关闭VPN或代理，并联系支持人员';

/** 常见机房 / VPS / VPN 出口的 ASN */
/** 公开的「高风险 ASN」名单（机房 / 防弹主机，共 723 个）：
 *  这类 ASN 基本只出现在服务器与代理出口上，普通宽带家用线路不会用到。
 *  来源：公开的 bad-asn-list。
 */
const BAD_ASNS = [
  1442, 3223, 3561, 3722, 3842, 4250, 4323, 4694, 4851, 5577, 6188, 6724, 6870, 6939,
  7203, 7349, 7489, 7506, 7595, 7598, 7850, 7979, 8075, 8100, 8455, 8477, 8556, 8560,
  8972, 9009, 9166, 9290, 9370, 9412, 9667, 9823, 9925, 10200, 10207, 10297, 10439, 10532,
  10929, 11230, 11235, 11274, 11588, 11831, 11878, 12586, 12617, 12876, 12989, 13209, 13213, 13647,
  13739, 13909, 13926, 13955, 14061, 14120, 14127, 14160, 14244, 14384, 14415, 14442, 14567, 14576,
  14618, 14708, 14986, 14987, 14992, 15003, 15083, 15169, 15189, 15395, 15497, 15510, 15626, 15734,
  15919, 16125, 16262, 16276, 16284, 16397, 16509, 16535, 16628, 16862, 16973, 17019, 17216, 17439,
  17669, 17881, 17918, 17920, 17971, 18120, 18450, 18570, 18779, 18978, 19084, 19133, 19234, 19318,
  19437, 19531, 19624, 19844, 19871, 19969, 20021, 20068, 20248, 20264, 20401, 20448, 20450, 20454,
  20473, 20598, 20692, 20738, 20773, 20836, 20860, 21100, 21159, 21217, 21321, 21859, 22152, 22363,
  22552, 22611, 22720, 22781, 22903, 23033, 23052, 23108, 23273, 23342, 23352, 23535, 23881, 24220,
  24381, 24482, 24549, 24558, 24611, 24679, 24725, 24768, 24875, 24931, 24940, 24958, 24961, 24971,
  24997, 25048, 25128, 25163, 25260, 25369, 25379, 25532, 25642, 25780, 25820, 25926, 26277, 26481,
  26484, 26978, 27175, 27223, 27229, 27257, 27357, 27589, 27597, 27640, 28099, 28216, 28333, 28747,
  28753, 28855, 28997, 29066, 29067, 29073, 29097, 29119, 29140, 29182, 29302, 29311, 29331, 29354,
  29452, 29465, 29550, 29691, 29713, 29748, 29802, 29838, 29854, 29869, 29883, 30083, 30152, 30176,
  30235, 30475, 30633, 30693, 30849, 30900, 30998, 31103, 31240, 31472, 31590, 31659, 31698, 31981,
  32097, 32181, 32244, 32275, 32306, 32338, 32400, 32475, 32489, 32613, 32647, 32740, 32780, 32911,
  33070, 33083, 33182, 33251, 33260, 33302, 33322, 33330, 33387, 33438, 33480, 33552, 33569, 33724,
  33785, 33891, 34305, 34432, 34541, 34649, 34745, 34971, 34989, 35017, 35278, 35295, 35366, 35415,
  35467, 35470, 35662, 35908, 35914, 35916, 35974, 36024, 36114, 36236, 36290, 36351, 36352, 36408,
  36536, 36666, 36791, 36873, 36887, 36920, 36970, 37018, 37088, 37153, 37170, 37209, 37230, 37248,
  37269, 37280, 37308, 37347, 37377, 37472, 37506, 37521, 37540, 37643, 37661, 37692, 37714, 38001,
  38107, 38279, 38894, 39020, 39326, 39351, 39392, 39451, 39458, 39572, 39704, 39756, 39839, 40156,
  40244, 40281, 40374, 40438, 40539, 40676, 40715, 40728, 40819, 40824, 40861, 41062, 41079, 41369,
  41427, 41562, 41653, 41665, 42120, 42160, 42210, 42244, 42311, 42331, 42399, 42400, 42418, 42442,
  42465, 42473, 42612, 42622, 42695, 42699, 42705, 42708, 42730, 42776, 42831, 43021, 43146, 43198,
  43289, 43317, 43350, 43472, 43541, 43620, 44050, 44066, 44398, 44901, 45102, 45152, 45179, 45187,
  45201, 45470, 45481, 45486, 45577, 45671, 45693, 45815, 45887, 46177, 46260, 46261, 46430, 46433,
  46475, 46562, 46664, 46805, 46816, 46844, 46873, 46945, 47143, 47161, 47172, 47205, 47328, 47385,
  47447, 47549, 47577, 47583, 47588, 47625, 48031, 48093, 48446, 48812, 48825, 48896, 49313, 49349,
  49453, 49485, 49505, 49532, 49544, 49693, 49815, 49834, 49949, 49981, 50297, 50465, 50608, 50613,
  50655, 50673, 50872, 50915, 50926, 50968, 50986, 51050, 51109, 51159, 51167, 51191, 51241, 51248,
  51290, 51294, 51395, 51430, 51447, 51698, 51731, 51765, 51852, 52048, 52173, 52219, 52236, 52270,
  52321, 52335, 52347, 52465, 52674, 52925, 53013, 53055, 53057, 53101, 53221, 53225, 53281, 53332,
  53340, 53342, 53370, 53559, 53589, 53597, 53667, 53755, 53850, 53889, 53914, 53918, 54104, 54203,
  54290, 54334, 54455, 54489, 54500, 54527, 54540, 54555, 54641, 54817, 54825, 54839, 55051, 55225,
  55229, 55286, 55293, 55536, 55720, 55761, 55799, 55933, 55967, 56106, 56110, 56322, 56617, 56630,
  56732, 56784, 56799, 56934, 57043, 57169, 57230, 57286, 57345, 57363, 57669, 57682, 57752, 57773,
  57858, 57879, 58073, 58113, 58305, 58667, 58797, 58922, 58936, 59135, 59253, 59349, 59432, 59504,
  59554, 59615, 59632, 59677, 59705, 59729, 59764, 59791, 59795, 59816, 59854, 60011, 60068, 60117,
  60118, 60404, 60476, 60485, 60505, 60558, 60567, 60739, 60781, 60800, 61102, 61107, 61147, 61157,
  61280, 61317, 61412, 61440, 62026, 62049, 62071, 62082, 62088, 62217, 62240, 62282, 62310, 62370,
  62471, 62540, 62563, 62567, 62605, 62651, 62756, 62838, 62899, 63008, 63018, 63119, 63128, 63129,
  63199, 63213, 63473, 63916, 63949, 64245, 64484, 132070, 132071, 132225, 132425, 132509, 132717, 132779,
  132816, 132869, 133120, 133143, 133229, 133296, 133393, 133480, 133752, 134451, 135822, 136258, 196645, 196678,
  196745, 196827, 197155, 197328, 197372, 197395, 197439, 197648, 197902, 197914, 198047, 198153, 198171, 198310,
  198313, 198347, 198375, 198414, 198432, 198651, 198968, 199129, 199213, 199481, 199653, 199733, 199847, 199883,
  199990, 199997, 200000, 200019, 200039, 200147, 200532, 200904, 201011, 201200, 201449, 201525, 201553, 201597,
  201630, 201634, 201670, 201702, 201709, 201862, 201983, 202023, 202053, 202118, 202836, 203523, 203629, 204196,
  206898, 212238, 262170, 262287, 262603, 262978, 262990, 263032, 263093, 263237, 327705, 327784, 327813, 327942,
  328035, 393326, 394256, 394330, 394380, 395089, 395111, 395978, 398779,
];

const PROXY_ASNS = new Set([
  14061, 46652,          // DigitalOcean
  63949,                 // Linode
  20473, 64515,          // Vultr / Choopa
  24940, 213230,         // Hetzner
  16276,                 // OVH
  51167, 141995,         // Contabo
  28753, 60781,          // Leaseweb
  9009,                  // M247
  16509, 14618, 8987,    // Amazon AWS
  396982, 19527,         // Google Cloud
  8075, 8068, 8069,      // Microsoft Azure
  31898,                 // Oracle Cloud
  45102, 37963,          // 阿里云
  132203, 45090,         // 腾讯云
  55990, 136907,         // 华为云
  12876,                 // Scaleway
  210644,                // Aeza
  44477,                 // PQ Hosting
  51852,                 // Private Layer
  40676,                 // Psychz
  46844,                 // Sharktech
  36352,                 // ColoCrossing
  54290,                 // Hostwinds
  204548,                // Kamatera
  8560,                  // IONOS
  197540,                // Netcup
  49505, 50340,          // Selectel / Hostkey
  62240,                 // Clouvider
  25820,                 // IT7 Networks（搬瓦工等）
  53667,                 // FranTech / BuyVM
  21859,                 // Zenlayer
  3214,                  // xTom
  26383,                 // Baxet Group（实测为机房出口）
]);
for (const a of BAD_ASNS) PROXY_ASNS.add(a);

/** 运营商名里出现这些词，基本就是机房或商业 VPN 线路 */
const PROXY_ORG_RE = /(vpn|proxy|proxies|hosting|dedicat|datacenter|data ?center|colo(cation)?|vps|cloud|anonym|privacy|tunnel|socks|shadowsocks|shadowsocksr|wireguard|nordvpn|expressvpn|surfshark|protonvpn|mullvad|windscribe|ipvanish|cyberghost|purevpn|vyprvpn|astrill|tunnelbear|private internet access|tor exit|torexit)/i;

/** 这些组织本身就承载海量正常用户，关键词命中也放行（避免误杀一整个 CDN） */
function isBenignOrg(org) {
  return /^(cloudflare|fastly|akamai)/i.test(String(org || ''));
}

function vpnBlockOn(env) {
  const v = String((env && env.VPN_BLOCK) || '').trim().toLowerCase();
  return !(v === 'off' || v === 'false' || v === '0');
}

/** 未识别线路的记账本（vpn:seen），用于事后发现新的机场 / VPN 线路 */
async function noteSeenLine(env, asn, org) {
  if (!asn && !org) return;
  try {
    const cur = (await env.USERS.get('vpn:seen', 'json')) || {};
    const key = String(asn || 0) + '|' + String(org || '').slice(0, 60);
    const rec = cur[key] || { asn: asn || 0, org: org || '', count: 0, firstAt: Date.now() };
    rec.count = (rec.count || 0) + 1;
    rec.lastAt = Date.now();
    cur[key] = rec;
    // 只保留最近 200 条，避免无限增长
    const keys = Object.keys(cur);
    if (keys.length > 200) {
      keys.sort((a, b) => (cur[b].lastAt || 0) - (cur[a].lastAt || 0));
      for (const k of keys.slice(200)) delete cur[k];
    }
    await env.USERS.put('vpn:seen', JSON.stringify(cur));
  } catch (e) { /* 记账失败不影响判定 */ }
}

/**
 * 额外规则放 KV（vpn:rules = {asns:[], keywords:[]}），
 * 发现新的机场 / VPN 线路时不用改代码重新部署，管理员调接口加一条即可。
 */
async function getProxyRules(env) {
  const out = { asns: new Set(), keywords: [], allow: new Set() };
  try {
    const raw = await env.USERS.get('vpn:rules', 'json');
    if (raw && typeof raw === 'object') {
      for (const a of raw.asns || []) {
        const n = Number(a);
        if (Number.isFinite(n) && n > 0 && n <= 4294967295) out.asns.add(n);
      }
      for (const k of raw.keywords || []) {
        const t = String(k || '').trim().toLowerCase();
        if (t.length >= 3 && t.length <= 40) out.keywords.push(t);
      }
      // 白名单：万一误封了正常线路，把它的 ASN 加进来立刻放行
      for (const a of raw.allowAsns || []) {
        const n = Number(a);
        if (Number.isFinite(n) && n > 0 && n <= 4294967295) out.allow.add(n);
      }
    }
  } catch (e) { /* KV 异常就当没有额外规则 */ }
  return out;
}

/**
 * 判断这次请求是不是走 VPN / 代理。
 * 没有 request.cf（本地开发、非 Cloudflare 环境）时一律放行，宁可漏判不误封。
 */
async function detectProxy(request, env) {
  if (!vpnBlockOn(env)) return { detected: false };
  const cf = request.cf;
  if (!cf) return { detected: false };

  const ip = request.headers.get('CF-Connecting-IP') || '';
  const asn = Number(cf.asn) || 0;
  const org = String(cf.asOrganization || '');

  // Cloudflare WARP：默认不算代理，除非显式要求
  const warpOn = /^(on|true|1)$/i.test(String((env && env.VPN_BLOCK_CF_WARP) || ''));
  if (asn === 13335) {
    return warpOn
      ? { detected: true, via: 'warp', asn, org, ip }
      : { detected: false, asn, org, ip };
  }

  const extra = await getProxyRules(env);

  // 白名单优先：管理员放行的线路一律不判代理
  if (asn && extra.allow.has(asn)) return { detected: false, whitelisted: true, asn, org, ip };

  if (asn && PROXY_ASNS.has(asn)) return { detected: true, via: 'asn', asn, org, ip };
  if (asn && extra.asns.has(asn)) return { detected: true, via: 'kv-asn', asn, org, ip };
  const orgLower = org.toLowerCase();
  if (orgLower && extra.keywords.some((k) => orgLower.includes(k))) {
    return { detected: true, via: 'kv-keyword', asn, org, ip };
  }

  if (org && !isBenignOrg(org) && PROXY_ORG_RE.test(org)) {
    return { detected: true, via: 'org', asn, org, ip };
  }

  // 可选：第三方 IP 情报（IPINTEL_URL 里用 {ip} 占位，返回 JSON 含 proxy/vpn/isProxy）
  if (env && env.IPINTEL_URL && ip) {
    try {
      const url = String(env.IPINTEL_URL).replace('{ip}', encodeURIComponent(ip));
      const ctl = new AbortController();
      const timer = setTimeout(() => ctl.abort(), 1500);
      const res = await fetch(url, { signal: ctl.signal, headers: { accept: 'application/json' } });
      clearTimeout(timer);
      if (res.ok) {
        const j = await res.json();
        const hit = j && (j.proxy === true || j.vpn === true || j.isProxy === true
          || Number(j.fraud_score) >= 80 || Number(j.risk) >= 80);
        if (hit) return { detected: true, via: 'intel', asn, org, ip };
      }
    } catch (e) {
      // 情报接口异常时放行：不能因为第三方挂了就把用户全封了
    }
  }
  return { detected: false, asn, org, ip };
}

/**
 * 检测到代理 → 立刻永久封号（并踢掉全部会话）。
 * 已经有封禁记录的不覆盖，保留管理员原先写下的原因。
 * 管理员不参与封号，避免自己出差连酒店 / 机场网络时被锁在门外。
 */
async function banForProxy(env, user, hit) {
  if (!user || !user.username) return false;
  if (isAdminRole(roleOf(user))) return false;
  const now = Date.now();
  if (banState(user, now).banned) return false;

  user.banned = true;
  user.bannedAt = now;
  user.bannedBy = 'system:vpn';
  user.banReason = 'proxy';
  user.banAsn = (hit && hit.asn) || null;
  user.banOrg = (hit && hit.org) || null;
  user.banIp = (hit && hit.ip) || null;
  delete user.banUntil;
  delete user.banFrom;

  await putUser(env, user);
  await deleteUserSessions(env, user.username);
  return true;
}

/**
 * 计算账户状态。前端状态栏完全依赖这个结果。
 *
 *   guest   —— 未登录           红点「登录以享受服务」
 *   admin   —— 管理员           绿点「账户正常」+ 右上角控制台（与已激活账户一致，不参与试用期倒计时）
 *   banned  —— 已被封禁         红点 + You are banned 弹窗
 *   trial   —— 试用期未结束     黄点「未激活，试用期仅剩…」（前端按 remainingMs 秒级倒数）
 *   blocked —— 试用期已到       黄点 + You are blocked 弹窗
 *   active  —— 已完成邮箱验证   绿点「账户正常」+ 右上角控制台
 *
 * 试用账户会额外返回 remainingMs / expiresAt：
 * 前端拿 remainingMs 换算成本地截止时刻再逐秒递减，
 * 这样即使客户端时钟不准，倒计时也不会算错；而真正的拦截始终由服务端判定。
 */
function accountStatus(user) {
  if (!user) {
    return { state: 'guest', dot: 'red', label: '登录以享受服务', activated: false, days: null, remainingMs: null };
  }

  // 管理员（主 / 副）：与已激活账户同款状态（绿点「账户正常」）。
  // 额外带 role，控制台据此显示「主管理员 / 副管理员」。管理员不参与试用期倒计时。
  if (user.isAdmin) {
    return {
      state: 'active',
      dot: 'green',
      label: '账户正常',
      activated: true,
      days: null,
      remainingMs: null,
      role: roleOf(user),
    };
  }

  // 被封禁：优先级仅次于管理员。仍然允许登录，目的是让他看到「You are banned」；
  // 但下载会被服务端拦掉。支持起止时间，到点自动解封。
  const ban = banState(user, Date.now());
  if (ban.banned) {
    return {
      state: 'banned',
      dot: 'red',
      // 状态栏左上角显示「账户异常」，剩余封禁时间由前端逐秒倒数
      // （永久封禁显示 -1天，和「试用期仅剩-1天」一个写法）
      label: '账户异常',
      activated: false,
      days: null,
      remainingMs: null,
      banned: true,
      banFrom: ban.from,
      banUntil: ban.until,
      banPermanent: !!ban.permanent,
      banRemainingMs: ban.remainingMs,
      bannedAt: user.bannedAt || null,
      bannedBy: user.bannedBy || null,
      // 'proxy' = 被 VPN/代理检测封的，前端据此显示专门的文案
      banReason: user.banReason || null,
      banOrg: user.banOrg || null,
    };
  }

  // 已激活 = 完成了电子邮件验证
  if (user.verified) {
    return { state: 'active', dot: 'green', label: '账户正常', activated: true, days: null, remainingMs: null };
  }

  // 试用账户：剩余时间精确到毫秒
  const start = Number(user.trialStart || user.createdAt || Date.now());
  const total = Number(user.trialDays) > 0 ? Number(user.trialDays) : TRIAL_DAYS;
  const expiresAt = start + total * 86400000;
  const remainingMs = Math.max(0, expiresAt - Date.now());
  // days 取上整：剩余 6 天多仍显示 7 天，与倒计时并存，供控制台等处使用
  const days = Math.ceil(remainingMs / 86400000);
  if (remainingMs > 0) {
    return {
      state: 'trial',
      dot: 'yellow',
      label: `未激活，试用期仅剩${days}天`,
      activated: false,
      days,
      remainingMs,
      expiresAt,
    };
  }
  return {
    state: 'blocked',
    dot: 'yellow',
    label: '未激活，试用期已到',
    activated: false,
    days: 0,
    remainingMs: 0,
    expiresAt,
  };
}

/** 读取会话对应的完整用户记录，用于计算实时状态 */
async function sessionUser(env, session) {
  if (!session) return null;
  return await getUser(env, session.username);
}

/** 确保试用账户存在（账户名 / 密码来自密钥，未配置则不建号） */
async function ensureTrial(env) {
  const name = trialUsername(env);
  const password = String(env.TRIAL_PASSWORD || '');
  if (!name || !password) return null;

  const existing = await env.USERS.get('user:' + name, 'json');
  if (existing) return existing;

  const salt = randomHex(16);
  const hash = await hashPassword(password, salt);
  const now = Date.now();
  const user = {
    username: name,
    email: '',
    salt,
    hash,
    isAdmin: false,
    verified: false,
    isTrial: true,
    trialStart: now,
    recoveryCode: '',
    createdAt: now,
  };
  await env.USERS.put('user:' + name, JSON.stringify(user));
  return user;
}

/** 确保管理员账户存在（首次访问时创建；账户名/密码来自密钥） */
async function ensureAdmin(env) {
  const name = adminUsername(env);
  const password = String(env.ADMIN_PASSWORD || '');
  if (!name || !password) return null;

  const existing = await env.USERS.get('user:' + name, 'json');
  if (existing) return existing;

  const salt = randomHex(16);
  const hash = await hashPassword(password, salt);
  const admin = {
    username: name,
    email: adminEmail(env),
    salt,
    hash,
    isAdmin: true,
    role: 'super',
    verified: true,
    createdAt: Date.now(),
  };
  admin.recoveryCode = await makeRecoveryCode(admin, password);
  await env.USERS.put('user:' + name, JSON.stringify(admin));
  return admin;
}

/* ========================== 会话 ========================== */

async function createSession(env, user) {
  const token = randomHex(32);
  await env.USERS.put(
    'session:' + token,
    JSON.stringify({
      username: user.username,
      email: user.email,
      isAdmin: !!user.isAdmin,
      expires: Date.now() + SESSION_TTL * 1000,
    }),
    { expirationTtl: SESSION_TTL }
  );
  // 反向索引：usess:<用户名>:<token> —— 值为空，只是个标记。
  // 「踢掉某个账户的全部会话」原本要 list 所有 session: 再逐个 get 比对用户名，
  // 会话一多就是 N+1 查询，会打爆 Workers 的子请求上限（免费版每请求 50 次）。
  // 有了这个索引就能直接按用户 list，复杂度从 O(全部会话) 降到 O(该用户会话)。
  try {
    await env.USERS.put(
      SESSION_INDEX_PREFIX + String(user.username || '').toLowerCase() + ':' + token,
      '1',
      { expirationTtl: SESSION_TTL }
    );
  } catch {
    /* 索引写失败不影响登录：踢会话时会退回全表扫描 */
  }
  const cookie =
    `session=${token}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${SESSION_TTL}`;
  return { token, cookie };
}

async function getSession(env, request) {
  const cookie = request.headers.get('Cookie') || '';
  const m = cookie.match(/(?:^|;\s*)session=([a-f0-9]{64})/);
  if (!m) return null;
  const s = await env.USERS.get('session:' + m[1], 'json');
  if (!s) return null;
  if (Date.now() > s.expires) {
    await env.USERS.delete('session:' + m[1]);
    return null;
  }
  return s;
}

/* ========================== GitHub 可达性探测 ==========================
 * 赞助页的 Star 卡片靠它显示 Online / Offline。
 *
 * 放服务端做的原因：浏览器探测不了 github.com —— 跨域会被 CORS 挡掉，
 * no-cors 又拿不到状态码，没法区分「真通了」和「返回 500」。
 *
 * 三个细节：
 *   1) 60 秒 Cache API 缓存 —— 多人刷新不会把 github.com 打爆，
 *      也避免 GitHub 偶尔抖一下页面就跟着闪；
 *   2) 3 秒超时 —— 挂住不返回时立刻判 offline，不拖住页面；
 *   3) 只看 status < 500 —— 200 / 3xx / 4xx 都说明网络通了，只有 5xx 才算不通。
 */
const GITHUB_PROBE_URL = 'https://github.com/';
const GITHUB_PROBE_TIMEOUT = 3000;
const GITHUB_CACHE_TTL = 60;   // 秒

async function handleGithubStatus() {
  const cache = typeof caches !== 'undefined' && caches.default ? caches.default : null;
  const cacheKey = new Request('https://cache.internal/github-status', { method: 'GET' });

  // 命中缓存直接回（缓存里已经是判定好的结果）
  if (cache) {
    try {
      const hit = await cache.match(cacheKey);
      if (hit) {
        const body = await hit.json();
        return json({ ...body, cached: true });
      }
    } catch {
      /* 缓存坏了就当没命中，继续真探测 */
    }
  }

  let online = false;
  let status = 0;
  let error = null;
  const started = Date.now();

  try {
    const ctl = new AbortController();
    const timer = setTimeout(() => ctl.abort(), GITHUB_PROBE_TIMEOUT);
    const res = await fetch(GITHUB_PROBE_URL, {
      method: 'HEAD',            // HEAD 不下载正文，省流量
      signal: ctl.signal,
      redirect: 'manual',        // 自己判断 3xx，别被重定向牵着跑
      headers: { 'user-agent': 'zrfeng-top-status-probe' },
    });
    clearTimeout(timer);
    status = res.status;
    online = status < 500;       // 2xx / 3xx / 4xx 都说明网络通
  } catch (e) {
    error = String((e && e.message) || e).slice(0, 120);
    online = false;
  }

  const body = { online, status, ms: Date.now() - started, checkedAt: Date.now(), error };

  // 写缓存（失败不影响返回）
  if (cache) {
    try {
      await cache.put(
        cacheKey,
        new Response(JSON.stringify(body), {
          headers: {
            'content-type': 'application/json; charset=utf-8',
            'cache-control': 'public, max-age=' + GITHUB_CACHE_TTL,
          },
        })
      );
    } catch {
      /* 缓存写失败忽略 */
    }
  }

  return json({ ok: true, ...body, cached: false });
}

/* ========================== 邮件发送 ========================== */

async function sendMail(env, to, subject, html) {
  if (!env.RESEND_API_KEY) {
    return { ok: false, message: '邮件服务未配置，请联系管理员' };
  }
  try {
    const r = await fetch('https://api.resend.com/emails', {
      method: 'POST',
      headers: {
        Authorization: 'Bearer ' + env.RESEND_API_KEY,
        'content-type': 'application/json',
      },
      body: JSON.stringify({
        from: env.MAIL_FROM || 'zrfeng.top <noreply@zrfeng.top>',
        to: [to],
        subject,
        html,
      }),
    });
    if (!r.ok) {
      const t = await r.text();
      return { ok: false, message: '邮件发送失败', detail: t.slice(0, 200) };
    }
    return { ok: true };
  } catch (e) {
    return { ok: false, message: '邮件发送异常', detail: String(e).slice(0, 200) };
  }
}

/* ========================== 路由处理 ========================== */

/** 读取 JSON 请求体 */
async function readJson(request) {
  try {
    return (await request.json()) || {};
  } catch {
    return {};
  }
}

/** 是否为正则允许的邮箱（给前端用的即时提示） */
function emailHint(raw) {
  const v = validateEmail(raw);
  return v.ok ? { ok: true } : { ok: false, message: v.message };
}

/** 发送验证码 */
async function handleSendCode(env, request, ip) {
  const body = await readJson(request);

  // 1) 先人机验证
  const human = await checkHuman(env, body, ip);
  if (!human.ok) return json({ ok: false, message: human.message }, 400);

  // 2) 再校验邮箱
  const v = validateEmail(body.email);
  if (!v.ok) return json({ ok: false, message: v.message }, 400);
  const email = v.email;

  // 2.5) 已注销的邮箱不可再注册，提前拦下以免白费一封邮件
  if (await isEmailRetired(env, email)) {
    return json({ ok: false, message: '该邮箱已注销，不可再次注册' }, 400);
  }

  // 3) 冷却限制
  const cd = await env.USERS.get('cooldown:' + email);
  if (cd) return json({ ok: false, message: '发送过于频繁，请稍后再试' }, 429);

  // 4) 生成并保存验证码
  const code = String(Math.floor(100000 + Math.random() * 900000));
  await env.USERS.put('code:' + email, JSON.stringify({ code, tries: 0 }), {
    expirationTtl: CODE_TTL,
  });
  await env.USERS.put('cooldown:' + email, '1', { expirationTtl: CODE_COOLDOWN });

  // 5) 发信
  const sent = await sendMail(
    env,
    email,
    '【zrfeng.top】邮箱验证码',
    `<div style="font-family:system-ui,-apple-system,'PingFang SC','Microsoft YaHei',sans-serif;padding:24px;background:#050807;color:#e8f5ee">
       <h2 style="color:#00ff8c;margin:0 0 12px">zrfeng.top 邮箱验证</h2>
       <p style="color:#a9c6b8;margin:0 0 16px">你的验证码是：</p>
       <p style="font-size:30px;letter-spacing:8px;font-weight:700;color:#00ff8c;margin:0 0 18px">${code}</p>
       <p style="color:#7fa893;font-size:13px;margin:0">10 分钟内有效，請勿泄露给他人。</p>
     </div>`
  );

  if (!sent.ok) return json({ ok: false, message: sent.message }, 502);

  // 开发期提示：未配置邮件服务时不泄露验证码到前端
  return json({ ok: true, message: '验证码已发送，请查收邮件（含垃圾箱）' });
}

/** 注册 */
async function handleRegister(env, request, ip) {
  const body = await readJson(request);

  // 同 IP 注册限制：放在最前面 —— 超限就不该让用户白做一遍验证码再被拒。
  // 管理员在控制台开关这个策略。
  if (ip) {
    try {
      const blockOn = await env.USERS.get(SIGNUP_BLOCK_KEY);
      if (blockOn === '1') {
        const used = Number(await env.USERS.get(REG_IP_PREFIX + ip)) || 0;
        if (used > 0) {
          return json({
            ok: false,
            message: '该网络下已注册过账户，管理员已关闭同一网络多次注册',
          }, 403);
        }
      }
    } catch {
      /* KV 读不到就不拦：不能因为存储抖动把正常注册堵死 */
    }
  }

  const human = await checkHuman(env, body, ip);
  if (!human.ok) return json({ ok: false, message: human.message }, 400);

  const v = validateEmail(body.email);
  if (!v.ok) return json({ ok: false, message: v.message }, 400);
  const email = v.email;

  // 已注销的邮箱永久不可再注册
  if (await isEmailRetired(env, email)) {
    return json({ ok: false, message: '该邮箱已注销，不可再次注册' }, 400);
  }

  const username = String(body.username || '').trim().toLowerCase();
  if (!/^[a-z0-9_-]{3,20}$/.test(username)) {
    return json({ ok: false, message: '用户名需 3-20 位，仅字母数字下划线连字符' }, 400);
  }
  if (reservedNames(env).has(username)) {
    return json({ ok: false, message: '该用户名为系统保留，请换一个' }, 400);
  }

  const password = String(body.password || '');
  if (password.length < 6) {
    return json({ ok: false, message: '密码至少 6 位' }, 400);
  }
  if (password.length > 128) {
    return json({ ok: false, message: '密码过长' }, 400);
  }

  // 校验验证码
  const rec = await env.USERS.get('code:' + email, 'json');
  if (!rec) return json({ ok: false, message: '验证码已过期，请重新获取' }, 400);
  if (rec.tries >= 5) {
    await env.USERS.delete('code:' + email);
    return json({ ok: false, message: '尝试次数过多，请重新获取验证码' }, 400);
  }
  if (String(body.code || '').trim() !== rec.code) {
    rec.tries = (rec.tries || 0) + 1;
    await env.USERS.put('code:' + email, JSON.stringify(rec), { expirationTtl: CODE_TTL });
    return json({ ok: false, message: '验证码不正确' }, 400);
  }

  // 唯一性
  if (await getUser(env, username)) {
    return json({ ok: false, message: '该用户名已被注册' }, 400);
  }
  const byEmail = await env.USERS.get('email:' + email);
  if (byEmail) {
    return json({ ok: false, message: '该邮箱已被注册' }, 400);
  }

  // 建号
  const salt = randomHex(16);
  const hash = await hashPassword(password, salt);
  // 注册来源：国家代码 + IP。管理员在控制台能看到「这个号从哪来」，
  // 排查批量注册 / 异常地区时有用。
  const cf = request.cf || {};
  const regCountry = String(cf.country || '').toUpperCase() || null;
  const user = {
    username,
    email,
    salt,
    hash,
    isAdmin: false,
    verified: true,
    createdAt: Date.now(),
    regCountry,
    regIp: ip || null,
  };
  user.recoveryCode = await makeRecoveryCode(user, password);
  await putUser(env, user);
  await env.USERS.delete('code:' + email);

  // 累加该 IP 的注册计数（永不过期）：用来判断「这个网络下已经有号了」
  if (ip) {
    try {
      const k = REG_IP_PREFIX + ip;
      const n = Number(await env.USERS.get(k)) || 0;
      await env.USERS.put(k, String(n + 1));
    } catch {
      /* 计数失败不影响注册 */
    }
  }

  // 注册时检测到 VPN / 代理：账号照样建出来，但立刻永久封停，不给会话
  const proxy = await detectProxy(request, env);
  if (proxy.detected) {
    await banForProxy(env, user, proxy);
    return json({
      ok: false,
      blocked: true,
      proxy: true,
      message: PROXY_BLOCK_MSG,
      account: accountStatus(user),
    }, 403);
  }

  const { cookie } = await createSession(env, user);
  return json(
    { ok: true, message: '注册成功', user: { username, email, isAdmin: false } },
    200,
    { 'Set-Cookie': cookie }
  );
}

/** 登录 */
async function handleLogin(env, request, ip) {
  // IP 频次闸：放在最前面，超限时连请求体都不解析
  if (ip) {
    try {
      const now = Date.now();
      const key = LOGIN_IP_PREFIX + ip + ':' + Math.floor(now / 60000);
      const n = Number(await env.USERS.get(key)) || 0;
      if (n >= LOGIN_IP_PER_MIN) {
        return json(
          { ok: false, message: '登录尝试过于频繁，请稍后再试' },
          429,
          { 'retry-after': '60' }
        );
      }
      await env.USERS.put(key, String(n + 1), { expirationTtl: 120 });
    } catch {
      /* 读不到计数就放行：不能因为 KV 抖动把所有人挡在门外 */
    }
  }

  const body = await readJson(request);

  const human = await checkHuman(env, body, ip);
  if (!human.ok) return json({ ok: false, message: human.message }, 400);

  const account = String(body.account || '').trim().toLowerCase();
  const password = String(body.password || '');
  if (!account || !password) {
    return json({ ok: false, message: '请输入账号和密码' }, 400);
  }

  // 管理员 / 试用账户首次登录时自动建号（账户名取自密钥，未配置则跳过）
  if (account && account === adminUsername(env)) await ensureAdmin(env);
  if (account && account === adminEmail(env)) await ensureAdmin(env);
  if (account && account === trialUsername(env)) await ensureTrial(env);

  const user = await findByLogin(env, account);
  if (!user) return json({ ok: false, message: '账号或密码错误' }, 401);

  // 账户被锁 → 直接拦下。已登录的设备不受影响（会话照常有效）。
  const lock = await getLock(env, user.username);
  if (lock) {
    return json({ ok: false, message: lockedMessage(lock), locked: true, until: lock.until }, 429);
  }

  const hash = await hashPassword(password, user.salt);
  if (!timingSafeEqual(hash, user.hash)) {
    // 密码错：累计 3 次锁 10 分钟
    const f = await recordFailure(env, user.username, 'login', LOGIN_FAIL_MAX);
    if (f.locked) {
      return json(
        { ok: false, message: lockedMessage({ until: f.until }), locked: true, until: f.until },
        429
      );
    }
    return json(
      {
        ok: false,
        message: '账号或密码错误',
        triesLeft: Math.max(0, LOGIN_FAIL_MAX - f.tries),
      },
      401
    );
  }
  // 密码对了 → 失败计数清零
  await clearFailures(env, user.username, 'login');

  // 登录时检测到 VPN / 代理：直接封号并拦下。
  // 管理员豁免（否则自己出差连酒店网络就被锁在门外）；
  // 若账号早已因别的原因被封，保持原来的提示，不覆盖成 VPN 文案。
  const proxy = await detectProxy(request, env);
  if (proxy.detected && !isAdminRole(roleOf(user))) {
    const alreadyBanned = banState(user, Date.now()).banned;
    const reportProxy = alreadyBanned ? user.banReason === 'proxy' : await banForProxy(env, user, proxy);
    if (reportProxy) {
      return json({
        ok: false,
        blocked: true,
        proxy: true,
        message: PROXY_BLOCK_MSG,
        account: accountStatus((await getUser(env, user.username)) || user),
      }, 403);
    }
  }

  // 二次验证（2FA）：账户设置里默认开着；关掉之后新设备登录不再要求验证
  const pref = await getPref(env, user.username);
  const twofa = twofaEnabled(pref);

  // 新设备登录验证：这台设备从没在该账户上成功登录过 → 需要额外确认身份（受 2FA 开关约束）
  const deviceId = deviceIdOf(request) || randomHex(16);
  if (twofa && !(await isKnownDevice(env, user, deviceId)) && !user.email) {
    // 没有邮箱 → 收不到验证码，改用「管理员给的密钥」
    const ticket = randomHex(16);
    await env.USERS.put(
      'devlogin:' + ticket,
      JSON.stringify({ username: user.username, deviceId, mode: 'key', tries: 0, at: Date.now() }),
      { expirationTtl: DEVLOGIN_TTL }
    );
    return json(
      {
        ok: false,
        needDeviceKey: true,
        ticket,
        message: '我们无法认证你的身份，请输入管理员给你的密钥，以帮助我们确认身份',
      },
      200,
      { 'Set-Cookie': deviceCookie(deviceId) }
    );
  }
  if (twofa && user.email && !(await isKnownDevice(env, user, deviceId))) {
    const ticket = randomHex(16);
    const code = String(Math.floor(100000 + Math.random() * 900000));
    await env.USERS.put(
      'devlogin:' + ticket,
      JSON.stringify({ username: user.username, deviceId, code, tries: 0, at: Date.now() }),
      { expirationTtl: DEVLOGIN_TTL }
    );
    await env.USERS.put('devcooldown:' + ticket, '1', { expirationTtl: CODE_COOLDOWN });
    const sent = await sendDeviceCode(env, user, code);
    if (!sent.ok) return json({ ok: false, message: sent.message }, 502);
    return json(
      {
        ok: false,
        needDeviceVerify: true,
        ticket,
        message: '这是一台新设备，验证码已发送到 ' + maskEmail(user.email),
        email: maskEmail(user.email),
      },
      200,
      { 'Set-Cookie': deviceCookie(deviceId) }
    );
  }

  // 走到这里说明这台设备已被放行（要么本来就是已知设备，要么 2FA 关着）。
  // 仍记一笔：用户以后把 2FA 打开时，这台设备不会被当成新设备。
  await rememberDevice(env, user.username, deviceId);

  const status = accountStatus(user);
  const { cookie } = await createSession(env, user);
  // device 标记要单独 append —— 和 session 一起塞数组会被拼成一条 Cookie
  const headers = new Headers({
    'content-type': 'application/json; charset=utf-8',
    'cache-control': 'no-store',
  });
  headers.append('Set-Cookie', cookie);
  headers.append('Set-Cookie', deviceCookie(deviceId));
  // 登录后进哪个语种站：账户里选过「所在地区」就按地区走，没选过就留在当前语种
  const site = await siteForUser(env, user, request);
  if (site.lang) headers.append('Set-Cookie', langCookieHeader(site.lang));
  return new Response(
    JSON.stringify({
      ok: true,
      message: '登录成功',
      user: {
        username: user.username,
        email: user.email,
        isAdmin: isAdminRole(roleOf(user)),
        role: roleOf(user),
        isSuper: roleOf(user) === 'super',
        region: site.region,
      },
      // 登录页拿到它就直接跳过去：'/zh_cn/' 或 '/en_us/'
      site: site.path,
      account: status,
    }),
    { status: 200, headers }
  );
}

/** 登出 */
async function handleLogout(env, request) {
  const cookie = request.headers.get('Cookie') || '';
  const m = cookie.match(/(?:^|;\s*)session=([a-f0-9]{64})/);
  if (m) {
    // 先读出是谁，才能顺手删掉反向索引键；
    // 不删的话索引会越积越多，而且会让 deleteUserSessions 白跑一趟。
    let uname = '';
    try {
      const sess = await env.USERS.get('session:' + m[1], 'json');
      uname = String((sess && sess.username) || '').toLowerCase();
    } catch {
      /* 读不到就算了，删会话本身就够 */
    }
    await env.USERS.delete('session:' + m[1]);
    if (uname) {
      try {
        await env.USERS.delete(SESSION_INDEX_PREFIX + uname + ':' + m[1]);
      } catch {
        /* 索引残留会在 TTL 后自动过期 */
      }
    }
  }
  return json({ ok: true }, 200, {
    'Set-Cookie': 'session=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0',
  });
}

/* ========================== 注销账户 ========================== */

/** 注销通知的 KV 键。管理员点「已读」即删除此键 */
const NOTICE_KEY = 'notice:deletions';
/** 通知最多保留多少条，防止无限增长 */
const NOTICE_MAX = 50;

/** 该邮箱是否已被注销、不可再次注册 */
async function isEmailRetired(env, email) {
  if (!email) return false;
  return !!(await env.USERS.get('retired:' + email));
}

/** 把邮箱永久加入「不可再注册」名单 */
async function retireEmail(env, email, username) {
  if (!email) return;
  await env.USERS.put('retired:' + email, JSON.stringify({ username, at: Date.now() }));
}

/** 记一条注销通知（管理员点已读前一直累积） */
async function recordDeletion(env, user) {
  let list = [];
  try {
    list = (await env.USERS.get(NOTICE_KEY, 'json')) || [];
  } catch {
    list = [];
  }
  if (!Array.isArray(list)) list = [];
  list.unshift({
    username: user.username,
    email: user.email || '',
    at: Date.now(),
    verified: !!user.verified,
  });
  await env.USERS.put(NOTICE_KEY, JSON.stringify(list.slice(0, NOTICE_MAX)));
}

/**
 * 踢掉某个账户的全部会话。
 * keepToken 用于「改密码」场景：踢掉其它设备，保留当前这台，免得用户改完立刻被登出。
 */
async function deleteUserSessions(env, username, keepToken) {
  const uname = String(username || '').toLowerCase();
  if (!uname) return 0;
  let removed = 0;

  // 首选：走反向索引，只碰这个账户自己的会话。
  // 复杂度 O(该用户会话数)，几十个账户同时在线也不会超限。
  try {
    const idx = await env.USERS.list({
      prefix: SESSION_INDEX_PREFIX + uname + ':',
      limit: 100,
    });
    for (const k of idx.keys) {
      const token = k.name.slice((SESSION_INDEX_PREFIX + uname + ':').length);
      if (keepToken && token === keepToken) continue;
      try {
        await env.USERS.delete('session:' + token);
        await env.USERS.delete(k.name);
        removed++;
      } catch {
        /* 单条失败继续下一条 */
      }
    }
    if (removed > 0) return removed;
    // 索引里一条都没有：可能是索引功能上线前的旧会话，落到下面的全表扫描
  } catch {
    /* 索引读失败 → 走全表扫描兜底 */
  }

  // 兜底：老会话没有索引键，只能扫。
  // 限制扫描条数，避免会话很多时把子请求额度打爆；
  // 扫不到的会话会在 SESSION_TTL 到期后自动失效。
  try {
    const list = await env.USERS.list({ prefix: 'session:', limit: 200 });
    for (const k of list.keys) {
      if (keepToken && k.name === 'session:' + keepToken) continue;
      const s = await env.USERS.get(k.name, 'json');
      if (s && String(s.username || '').toLowerCase() === uname) {
        await env.USERS.delete(k.name);
        removed++;
      }
    }
  } catch {
    /* 忽略：会话到期会自行失效 */
  }
  return removed;
}

/** 取当前会话对应的用户，并做「能否注销」的通用校验 */
async function deleteGuard(env, request) {
  const session = await getSession(env, request);
  if (!session) return { error: json({ ok: false, message: '请先登录', needLogin: true }, 401) };
  const user = await sessionUser(env, session);
  if (!user) return { error: json({ ok: false, message: '账户不存在' }, 404) };
  // 保护系统账户：管理员注销掉就没人能管理了；42 是公开的共享试用号，
  // 谁都能登录，若允许注销，任何人都能把演示账号弄没。
  if (user.isAdmin) return { error: json({ ok: false, message: '管理员账户不可注销' }, 403) };
  if (user.isTrial) return { error: json({ ok: false, message: '试用账户不可注销' }, 403) };
  if (!user.email) return { error: json({ ok: false, message: '该账户没有绑定邮箱，无法发送确认邮件' }, 400) };
  return { session, user };
}

/**
 * 注销第一步：校验密码，然后往绑定邮箱发一封注销确认码。
 * 真正的删除发生在第二步（handleDeleteConfirm），避免误触即刻删号。
 */
async function handleDeleteRequest(env, request) {
  const g = await deleteGuard(env, request);
  if (g.error) return g.error;
  const { user } = g;

  const body = await readJson(request);
  const password = String(body.password || '');
  if (!password) return json({ ok: false, message: '请输入密码' }, 400);

  const hash = await hashPassword(password, user.salt);
  if (!timingSafeEqual(hash, user.hash)) {
    return json({ ok: false, message: '密码不正确' }, 401);
  }

  // 冷却：同一账户 60 秒内只能发一次确认码
  const ck = 'delcooldown:' + user.username;
  if (await env.USERS.get(ck)) {
    return json({ ok: false, message: '确认码刚发过，请稍后再试或查看邮箱' }, 429);
  }

  const code = String(Math.floor(100000 + Math.random() * 900000));
  await env.USERS.put(
    'delcode:' + user.username,
    JSON.stringify({ code, tries: 0, email: user.email }),
    { expirationTtl: DELCODE_TTL }
  );
  await env.USERS.put(ck, '1', { expirationTtl: CODE_COOLDOWN });

  const sent = await sendMail(
    env,
    user.email,
    '【zrfeng.top】注销账户确认',
    `<div style="font-family:system-ui,-apple-system,'PingFang SC','Microsoft YaHei',sans-serif;padding:24px;background:#050807;color:#e8f5ee">
       <h2 style="color:#ff5c5c;margin:0 0 12px">注销账户确认</h2>
       <p style="color:#a9c6b8;margin:0 0 16px">你正在注销 zrfeng.top 的账户 <b style="color:#00ff8c">${user.username}</b>。确认码是：</p>
       <p style="font-size:30px;letter-spacing:8px;font-weight:700;color:#ff5c5c;margin:0 0 18px">${code}</p>
       <p style="color:#7fa893;font-size:13px;margin:0 0 8px">10 分钟内有效。</p>
       <p style="color:#7fa893;font-size:13px;margin:0">注销后该邮箱<b>不可再次注册</b>，账户数据将被删除且无法恢复。</p>
       <p style="color:#5c7a6b;font-size:12px;margin:16px 0 0">如果这不是你本人操作，请忽略本邮件，账户不会有任何变化。</p>
     </div>`
  );
  if (!sent.ok) return json({ ok: false, message: sent.message }, 502);

  return json({
    ok: true,
    message: '确认码已发送到 ' + maskEmail(user.email),
    needCode: true,
  });
}

/** 把邮箱打码，避免接口回显完整地址 */
function maskEmail(email) {
  const s = String(email || '');
  const i = s.indexOf('@');
  if (i <= 0) return '你的邮箱';
  const name = s.slice(0, i);
  const head = name.slice(0, Math.min(2, name.length));
  return head + '***' + s.slice(i);
}

/**
 * 注销第二步（二次确认）：校验邮件里的确认码，通过后才真正删除。
 */
async function handleDeleteConfirm(env, request) {
  const g = await deleteGuard(env, request);
  if (g.error) return g.error;
  const { user } = g;

  const body = await readJson(request);
  const input = String(body.code || '').trim();
  if (!/^\d{6}$/.test(input)) return json({ ok: false, message: '请输入 6 位确认码' }, 400);

  const rec = await env.USERS.get('delcode:' + user.username, 'json');
  if (!rec) return json({ ok: false, message: '确认码已过期，请重新获取' }, 400);
  if (rec.tries >= 5) {
    await env.USERS.delete('delcode:' + user.username);
    return json({ ok: false, message: '尝试次数过多，请重新获取确认码' }, 400);
  }
  if (String(input) !== String(rec.code)) {
    rec.tries = (rec.tries || 0) + 1;
    await env.USERS.put('delcode:' + user.username, JSON.stringify(rec), { expirationTtl: DELCODE_TTL });
    return json({ ok: false, message: '确认码不正确' }, 400);
  }

  // 1) 邮箱拉黑，永久不可再注册
  await retireEmail(env, user.email, user.username);
  // 2) 删除账户与邮箱索引
  await env.USERS.delete('user:' + user.username);
  if (user.email) await env.USERS.delete('email:' + user.email);
  // 3) 清掉所有会话与确认码
  const sessions = await deleteUserSessions(env, user.username);
  await env.USERS.delete('delcode:' + user.username);
  // 4) 释放该 IP 的注册计数 —— 否则这个网络的用户即使把号删了，
  //    只要管理员开着「同 IP 限制」就永远无法再注册。
  if (user.regIp) {
    try {
      const k = REG_IP_PREFIX + user.regIp;
      const n = Number(await env.USERS.get(k)) || 0;
      if (n <= 1) await env.USERS.delete(k);
      else await env.USERS.put(k, String(n - 1));
    } catch {
      /* 计数没减掉不影响注销本身 */
    }
  }

  // 5) 给管理员留一条通知
  await recordDeletion(env, user);

  return json(
    {
      ok: true,
      message: '账户已注销',
      detail: '该邮箱已不可再次注册，账户数据已删除。',
      removedSessions: sessions,
    },
    200,
    { 'Set-Cookie': 'session=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0' }
  );
}

/**
 * 下载链接 —— 只有登录用户才能拿到。
 * 现在只有一份站内文件（《听潮》），直接从 KV 读取返回，不再有第三方网盘链接。
 */
async function handleDownloads(env, request) {
  const session = await getSession(env, request);
  if (!session) {
    return json({ ok: false, message: '请先登录后再下载', needLogin: true }, 401);
  }

  // 试用期已到的账户不能下载，必须联系管理员激活
  const user = await sessionUser(env, session);
  const status = accountStatus(user);
  if (status.state === 'blocked') {
    return json(
      { ok: false, message: '账户试用期已到，请联系管理员以激活账户', blocked: true, needLogin: false, account: status },
      403
    );
  }
  // 被封禁的账户同样拿不到任何下载链接
  if (status.state === 'banned') {
    return json(
      { ok: false, message: '该账户已被封禁，请联系管理员', banned: true, needLogin: false, account: status },
      403
    );
  }

  const rec = await readNovelFile(env);
  return json({
    ok: true,
    // 站内直接下载：不再有任何第三方网盘链接
    file: {
      name: rec ? rec.name : '',
      size: rec ? Number(rec.size) || 0 : 0,
      type: rec ? rec.type || '' : '',
      available: !!rec,
      url: '/api/novel/download',
    },
    account: status,
  });
}

/* ========================== 站内文件（《听潮》） ========================== */

/** 站内文件的 KV 键 */
const NOVEL_KEY = 'file:novel';

/** 读取站内文件记录；没上传或数据损坏都返回 null */
async function readNovelFile(env) {
  try {
    const rec = await env.USERS.get(NOVEL_KEY, 'json');
    if (!rec || !rec.b64) return null;
    return rec;
  } catch {
    return null;
  }
}

/** 文件大小上限（base64 后仍要留在 KV 单值 25MB 以内） */
const NOVEL_MAX_BYTES = 15 * 1024 * 1024;

/**
 * 上传 / 替换站内文件（仅管理员）。
 * 存进 KV 而不是仓库 —— 仓库是公开的，放进去等于把小说公开发布。
 */
async function handleAdminUploadNovel(env, request) {
  const guard = await requireAdmin(env, request);
  if (guard.error) return guard.error;

  const body = await readJson(request);
  const name = String(body.name || '').trim() || 'download.docx';

  // content-type 白名单：只允许「下载即文件」的类型。
  // 早先直接采信客户端传来的 type，管理员误传一个 text/html 就会让
  // 所有用户下载时把它当网页渲染并执行脚本（同源 XSS）。
  // 这里做两层：危险类型一律改回 octet-stream；认不出的也降级。
  const SAFE_TYPES = [
    'application/pdf',
    'application/msword',
    'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
    'application/vnd.ms-excel',
    'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
    'application/vnd.ms-powerpoint',
    'application/vnd.openxmlformats-officedocument.presentationml.presentation',
    'application/epub+zip',
    'application/zip',
    'application/octet-stream',
    'text/plain',
    'image/jpeg',
    'image/png',
    'image/gif',
    'image/webp',
  ];
  const rawType = String(body.type || '').trim().toLowerCase().split(';')[0].trim();
  const type = SAFE_TYPES.indexOf(rawType) >= 0 ? rawType : 'application/octet-stream';
  const b64 = String(body.b64 || '').replace(/\s+/g, '');
  if (!b64) return json({ ok: false, message: '缺少文件内容' }, 400);

  // base64 长度 → 原始字节数的近似值
  const size = Math.floor((b64.length * 3) / 4);
  if (size > NOVEL_MAX_BYTES) {
    return json({ ok: false, message: '文件过大（上限 ' + Math.round(NOVEL_MAX_BYTES / 1024 / 1024) + ' MB）' }, 400);
  }
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(b64)) {
    return json({ ok: false, message: '文件内容不是合法的 base64' }, 400);
  }

  const rec = { name, type, size, b64, uploadedAt: Date.now(), uploadedBy: guard.session.username };
  await env.USERS.put(NOVEL_KEY, JSON.stringify(rec));

  return json({ ok: true, message: '已更新站内文件：' + name, file: { name, type, size } });
}

/**
 * 站内文件下载 —— 必须登录，且被封禁 / 试用到期的账户拿不到。
 * 文件从 KV 取出后由本 Worker 直接返回，不经过任何第三方网盘。
 */
async function handleNovelDownload(env, request) {
  const session = await getSession(env, request);
  if (!session) {
    return json({ ok: false, message: '请先登录后再下载', needLogin: true }, 401);
  }

  const user = await sessionUser(env, session);
  const status = accountStatus(user);
  if (status.state === 'blocked') {
    return json(
      { ok: false, message: '账户试用期已到，请联系管理员以激活账户', blocked: true, needLogin: false, account: status },
      403
    );
  }
  if (status.state === 'banned') {
    return json(
      { ok: false, message: '该账户已被封禁，请联系管理员', banned: true, needLogin: false, account: status },
      403
    );
  }

  const rec = await readNovelFile(env);
  if (!rec) {
    return json({ ok: false, message: '文件尚未上传，请联系管理员' }, 404);
  }

  // base64 → 字节
  const bin = atob(rec.b64);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);

  const name = rec.name || 'download.bin';
  const ascii = name.replace(/[^\x20-\x7e]/g, '_').replace(/"/g, '');
  // 存量数据里可能还存着旧的脏 type，这里再兜一层：
  // 任何会被浏览器当页面解析的类型，一律降级成二进制流。
  const RENDERABLE = /^(text\/html|application\/xhtml|image\/svg|text\/xml|application\/xml)/i;
  const safeType = RENDERABLE.test(String(rec.type || ''))
    ? 'application/octet-stream'
    : (rec.type || 'application/octet-stream');

  return new Response(bytes, {
    status: 200,
    headers: {
      'content-type': safeType,
      'content-length': String(bytes.length),
      // 中文文件名用 filename* 传，兼容各浏览器
      'content-disposition': 'attachment; filename="' + ascii + '"; filename*=UTF-8\'\'' + encodeURIComponent(name),
      'cache-control': 'no-store',
      // 禁止浏览器自行嗅探类型（否则 octet-stream 也可能被猜成 html）
      'x-content-type-options': 'nosniff',
    },
  });
}

/* ========================== 意见工单 ========================== */

/** 按「码点」截断，免得把一个 emoji 切成半个 */
function capText(s, n) {
  return Array.from(String(s == null ? '' : s)).slice(0, n).join('');
}

/** 工单里的「字数」：先去掉所有空白，再按码点算（一个 emoji 算一个字） */
function ticketLen(s) {
  return Array.from(String(s == null ? '' : s).replace(/\s+/gu, '')).length;
}

/**
 * 里面有没有「文字」——汉字、字母、假名、谚文都算。
 * 纯数字、纯标点、纯符号（包括纯 emoji）一律返回 false。
 */
function ticketHasWord(s) {
  return /\p{L}/u.test(String(s == null ? '' : s));
}

/**
 * 判定垃圾工单。返回 null 表示正常工单；否则返回 { code, message }。
 * 命中任意一条就算垃圾工单（用户要求）：
 *   title_short  标题少于 3 个字
 *   body_short   正文少于 10 个字
 *   no_text      标题或正文里一个文字都没有（全是数字 / 标点 / 符号）
 */
function ticketSpam(title, body) {
  if (ticketLen(title) < TICKET_TITLE_MIN) {
    return {
      code: 'title_short',
      message: '标题至少要 ' + TICKET_TITLE_MIN + ' 个字，这条已按垃圾工单销毁，补充后可以重新提交。',
    };
  }
  if (ticketLen(body) < TICKET_BODY_MIN) {
    return {
      code: 'body_short',
      message: '正文至少要 ' + TICKET_BODY_MIN + ' 个字，这条已按垃圾工单销毁，补充后可以重新提交。',
    };
  }
  if (!ticketHasWord(title) || !ticketHasWord(body)) {
    return {
      code: 'no_text',
      message: '标题或正文里没有实际文字（全是数字或标点），这条已按垃圾工单销毁。',
    };
  }
  return null;
}

/** 工单算在哪一天（按东八区，凌晨 0 点换日） */
function ticketDayKey(ts) {
  return new Date(Number(ts) + 8 * 3600000).toISOString().slice(0, 10);
}

/**
 * 取出工单，新的在前。
 * 键是 ticket:<15 位补零时间戳>-<随机 hex>，字典序倒排就是时间倒序。
 */
async function listTickets(env, limit = TICKET_MAX_KEEP) {
  let keys = [];
  try {
    const r = await env.USERS.list({ prefix: TICKET_PREFIX, limit });
    keys = (r && r.keys) || [];
  } catch {
    return [];
  }
  keys.sort((a, b) => (a.name < b.name ? 1 : a.name > b.name ? -1 : 0));
  const out = [];
  for (const k of keys) {
    let t = null;
    try {
      t = await env.USERS.get(k.name, 'json');
    } catch {
      t = null;
    }
    if (!t || typeof t !== 'object') continue;
    out.push(Object.assign({ id: k.name.slice(TICKET_PREFIX.length) }, t));
  }
  return out;
}

/**
 * 提交工单。**不需要登录** —— 被封禁、未激活的人正是靠这里联系管理员，
 * 所以「联系我们」页不弹任何遮罩、这个接口也不要求会话。
 */
async function handleTicketSubmit(env, request, ip) {
  const body = await readJson(request);

  // 机器人陷阱：这个输入框对正常用户是隐藏的（没人会去填）。
  // 但浏览器的自动填充偶尔会去填隐藏字段，所以再加一条「时间闸」：
  // 只有「填了陷阱」而且「打开页面后 3 秒内就提交」（或者干脆没报耗时）才算机器人。
  // 人正常打字怎么也要几秒，所以真实用户不会被误伤。
  const elapsed = Number(body.elapsedMs);
  const trapFilled = !!String(body.site || body.website || '').trim();
  if (trapFilled && (!Number.isFinite(elapsed) || elapsed < 3000)) {
    return json({ ok: true, message: '工单已提交，我会尽快查看。' });
  }

  const title = capText(String(body.title || '').trim(), TICKET_TITLE_MAX + 1);
  const text = capText(String(body.body || body.content || '').trim(), TICKET_BODY_MAX + 1);
  const contact = capText(String(body.contact || '').trim(), TICKET_CONTACT_MAX + 1);

  // 两个都是空的：这是「忘了填」，按普通表单提示处理，不算垃圾工单
  if (!title && !text) {
    return json({ ok: false, message: '请填写标题和正文内容' }, 400);
  }

  // 垃圾工单：就地销毁 —— 不写 KV、不留记录、不占任何计数。
  // 先判垃圾再谈写库，机器人刷垃圾也烧不掉 KV 的免费写入额度。
  const spam = ticketSpam(title, text);
  if (spam) {
    return json({ ok: false, spam: true, code: spam.code, message: spam.message }, 400);
  }

  if (Array.from(title).length > TICKET_TITLE_MAX) {
    return json({ ok: false, message: '标题太长了，最多 ' + TICKET_TITLE_MAX + ' 个字' }, 400);
  }
  if (Array.from(text).length > TICKET_BODY_MAX) {
    return json({ ok: false, message: '正文太长了，最多 ' + TICKET_BODY_MAX + ' 个字' }, 400);
  }

  const now = Date.now();
  const today = ticketDayKey(now);
  const existing = await listTickets(env, TICKET_MAX_KEEP + 50);

  // 保护 KV 免费额度：每天最多收 TICKET_DAILY_MAX 条
  const todayCount = existing.filter((t) => ticketDayKey(t.at) === today).length;
  if (todayCount >= TICKET_DAILY_MAX) {
    return json(
      { ok: false, message: '今天收到的工单太多了，请明天再来（每日上限 ' + TICKET_DAILY_MAX + ' 条）' },
      429
    );
  }

  // 同一个 IP 一分钟只能提交一条，挡住连点
  const cdKey = TICKET_CD_PREFIX + (ip || 'unknown');
  try {
    if (await env.USERS.get(cdKey)) {
      return json({ ok: false, message: '提交得太频繁了，请等一分钟再试' }, 429);
    }
  } catch {
    /* 读不到就不拦 */
  }

  // 登录用户自动带上账户名，管理员一看就知道是谁提的；
  // 未登录的就留空，控制台显示成「未登录用户」。
  let account = '';
  try {
    const s = await getSession(env, request);
    if (s) {
      const u = await sessionUser(env, s);
      account = (u && u.username) || s.username || '';
    }
  } catch {
    account = '';
  }

  // 勾了「匿名发送」：控制台只显示「已匿名」，并且这条工单会被排到最下面。
  // 注意 account 仍然照存 —— 只是不下发给控制台。
  const anonymous = body.anonymous === true || body.anon === true;

  // 键是 ticket:<15 位时间戳>-<随机>，靠字典序倒排来排「新的在前」。
  // 同一毫秒收到的两条会撞时间戳、只能靠随机段比大小，顺序就不稳定了；
  // 这里顺手在已有列表上取最大值 +1ms，让键严格递增（不多花一次 KV 读）。
  const lastAt = existing.reduce((mx, x) => Math.max(mx, Number(x.at) || 0), 0);
  const at = Math.max(now, lastAt + 1);

  const id = String(at).padStart(15, '0') + '-' + randomHex(3);
  try {
    const rec = { title, body: text, contact, account, at };
    if (anonymous) rec.anonymous = true;
    // 记下设备 cookie：未登录的人以后也能在「通知板块 → 我的消息」里
    // 找到这条工单并看到管理员的回复（换设备或清缓存就找不到了，界面上有提示）。
    const dev = deviceIdOf(request);
    if (dev) rec.dev = String(dev);
    await env.USERS.put(TICKET_PREFIX + id, JSON.stringify(rec));
    await env.USERS.put(cdKey, String(now), { expirationTtl: TICKET_COOLDOWN });
  } catch {
    return json({ ok: false, message: '工单没能保存，请稍后再试' }, 500);
  }

  // 只留最近 TICKET_MAX_KEEP 条，超出的从最旧的删
  const keep = [id].concat(existing.map((t) => t.id));
  for (const old of keep.slice(TICKET_MAX_KEEP)) {
    try {
      await env.USERS.delete(TICKET_PREFIX + old);
    } catch {
      /* 忽略 */
    }
  }

  return json({ ok: true, message: '工单已提交，我会尽快查看。', id });
}

/** 管理员工单列表 */
async function handleAdminTickets(env, request) {
  const guard = await requireAdmin(env, request);
  if (guard.error) return guard.error;

  const all = await listTickets(env, 500);
  let lastRead = 0;
  try {
    lastRead = Number(await env.USERS.get(TICKET_READ_KEY)) || 0;
  } catch {
    lastRead = 0;
  }
  const now = Date.now();

  // 一条工单的「最后动静」时间：提交时间与最后一条回复里取大的。
  // 「有 N 条新」和排序都用它，这样用户追加回复也能重新顶上来。
  const lastAct = (t) => {
    const reps = Array.isArray(t.replies) ? t.replies : [];
    return reps.reduce((mx, r) => Math.max(mx, Number(r.at) || 0), Number(t.at) || 0);
  };

  // 未回复的用户留言（管理员还没看过的）
  const needReply = (t) => {
    const reps = Array.isArray(t.replies) ? t.replies : [];
    const last = reps.length ? reps[reps.length - 1] : null;
    return !last || last.by !== 'admin';
  };

  // 优先级：匿名工单排在所有具名工单后面（各自仍然新的在前）。
  // 排序只在这里做，不动 listTickets —— 那边的顺序还要用来算每日上限和淘汰最旧的。
  const ordered = all.slice().sort((a, b) => {
    const ax = a.anonymous === true ? 1 : 0;
    const bx = b.anonymous === true ? 1 : 0;
    if (ax !== bx) return ax - bx;
    return lastAct(b) - lastAct(a);
  });

  return json({
    ok: true,
    count: all.length,
    today: all.filter((t) => ticketDayKey(t.at) === ticketDayKey(now)).length,
    dailyMax: TICKET_DAILY_MAX,
    maxKeep: TICKET_MAX_KEEP,
    unread: all.filter((t) => lastAct(t) > lastRead).length,
    lastReadAt: lastRead || null,
    anonymousCount: all.filter((t) => t.anonymous === true).length,
    // 有几条是「用户还在等回复」的（最后一条不是管理员发的）
    pendingCount: all.filter(needReply).length,
    tickets: ordered.slice(0, 50).map((t) => {
      const anon = t.anonymous === true;
      const reps = Array.isArray(t.replies) ? t.replies : [];
      return {
        id: t.id,
        title: String(t.title || ''),
        body: String(t.body || ''),
        contact: String(t.contact || ''),
        // 匿名工单不下发用户名：控制台就只显示「已匿名」。
        // （KV 里其实还留着 account，万一以后要追溯；要连记录都不留，说一声改一行即可）
        account: anon ? '' : String(t.account || ''),
        anonymous: anon,
        at: Number(t.at) || 0,
        lastAt: lastAct(t),
        replyCount: reps.length,
        pending: needReply(t),
        replies: reps.slice(-30).map((r) => ({
          at: Number(r.at) || 0,
          by: r.by === 'admin' ? 'admin' : 'user',
          text: String(r.text || ''),
        })),
      };
    }),
  });
}

/** 管理员点「已读」：记下时间，下次就能算出有几条新工单 */
async function handleAdminTicketsRead(env, request) {
  const guard = await requireAdmin(env, request);
  if (guard.error) return guard.error;
  const now = Date.now();
  try {
    await env.USERS.put(TICKET_READ_KEY, String(now));
  } catch {
    /* 忽略 */
  }
  return json({ ok: true, message: '已标记为已读', lastReadAt: now });
}

/** 管理员删除工单：带 id 删一条，带 all:true 全部清空 */
async function handleAdminTicketsDelete(env, request) {
  const guard = await requireAdmin(env, request);
  if (guard.error) return guard.error;

  const body = await readJson(request);

  if (body.all) {
    const all = await listTickets(env, 1000);
    let n = 0;
    for (const t of all) {
      try {
        await env.USERS.delete(TICKET_PREFIX + t.id);
        n++;
      } catch {
        /* 忽略 */
      }
    }
    return json({ ok: true, message: '已清空 ' + n + ' 条工单', deleted: n });
  }

  const id = String(body.id || '').trim();
  // 严格校验编号，只可能删到 ticket: 前缀下的键，删不到别的东西
  if (!/^\d{15}-[0-9a-f]{6}$/.test(id)) {
    return json({ ok: false, message: '工单编号不正确' }, 400);
  }
  await env.USERS.delete(TICKET_PREFIX + id);
  return json({ ok: true, message: '已删除该工单', deleted: 1 });
}

/* ========================== 聊天室 ========================== */

/**
 * 聊天室：KV 轮询式，不依赖 Durable Objects。
 *
 * 键：chat:<15 位时间戳>-<随机>，字典序即时间序。
 * 前端带 ?since=<最后一条 id> 只拉增量，避免每 2 秒把整屋拉一遍。
 * 上限 CHAT_MAX_KEEP 条，超出的从最旧的删，防止把 KV 写爆。
 * 在线状态用 chat:online:<who> 键 + TTL 自动过期，不需要定时清理。
 */
const CHAT_PREFIX = 'chat:';

/** 聊天室最多保留多少条消息 */
const CHAT_MAX_KEEP = 300;

/** 单次拉取最多返回多少条 */
const CHAT_PAGE_MAX = 60;

/** 一条消息最长多少字 */
const CHAT_TEXT_MAX = 500;

/** 昵称最长多少字 */
const CHAT_NAME_MAX = 24;

/** 同一个人两条消息的最小间隔（毫秒），挡住刷屏 */
const CHAT_COOLDOWN_MS = 1500;

/** 同一个 IP 一分钟最多发多少条 */
const CHAT_IP_PER_MIN = 20;

/** 在线状态键前缀与过期时间（秒） */
const CHAT_ONLINE_PREFIX = 'chat:online:';
const CHAT_ONLINE_TTL = 90;

/** 取出最近 limit 条消息，新的在前（键字典序倒排） */
async function listChat(env, limit = CHAT_PAGE_MAX) {
  let keys = [];
  try {
    const r = await env.USERS.list({ prefix: CHAT_PREFIX, limit });
    keys = (r && r.keys) || [];
  } catch {
    return [];
  }
  // 只留真正的消息键：'chat:' 前缀下还有 chatcd:（冷却）、chatip:（IP 限流）、
  // chat:online:（在线标记），它们不是消息，别混进来
  keys = keys.filter(
    (k) =>
      !k.name.startsWith(CHAT_ONLINE_PREFIX) &&
      !k.name.startsWith('chatcd:') &&
      !k.name.startsWith('chatip:')
  );
  keys.sort((a, b) => (a.name < b.name ? 1 : a.name > b.name ? -1 : 0));
  const out = [];
  for (const k of keys) {
    let m = null;
    try {
      m = await env.USERS.get(k.name, 'json');
    } catch {
      m = null;
    }
    if (!m || typeof m !== 'object') continue;
    out.push(Object.assign({ id: k.name.slice(CHAT_PREFIX.length) }, m));
  }
  return out;
}

/** GET /api/chat?since=…：拉消息 + 在线人数 + 我的身份 */
/**
 * 聊天室身份：只认已登录用户。
 *
 * 与旧版最大的区别 —— 未登录的人**进不来**。
 * 旧版给游客派一个 guest-xxxx 的临时昵称，那套已经下线了。
 * 现在身份完全来自站内的 session（HttpOnly Cookie），客户端声明的一律不信。
 */
async function chatRequireLogin(env, request) {
  const session = await getSession(env, request);
  if (!session) {
    return { error: json({ ok: false, needLogin: true, message: '请先登录后再进入聊天室' }, 401) };
  }
  const user = await sessionUser(env, session);
  if (!user) {
    return { error: json({ ok: false, needLogin: true, message: '账户不存在，请重新登录' }, 401) };
  }
  const ban = banState(user, Date.now());
  if (ban.banned) {
    return { error: json({ ok: false, message: '该账户已被封禁' }, 403) };
  }
  const isAdmin = isAdminRole(roleOf(user));
  return {
    who: 'u:' + String(user.username).toLowerCase(),
    name: user.username,
    account: user.username,
    isAdmin,
    role: roleOf(user),
    loggedIn: true,
    device: deviceIdOf(request) || '',
  };
}

/** 拿到唯一的聊天室 DO 实例 */
function chatStub(env) {
  return env.CHATROOM.get(env.CHATROOM.idFromName('main'));
}

/**
 * GET /api/chat/socket：WebSocket 升级。
 *
 * 身份在这里校验通过后，才把用户名塞进 query 交给 DO。
 * DO 只认 Worker 传过去的身份 —— 客户端伪造 query 没用，
 * 因为这条路由根本不会把未经校验的连接放行。
 */
async function handleChatSocket(env, request) {
  const who = await chatRequireLogin(env, request);
  if (who.error) return who.error;

  // 身份用**请求头**传给 DO，不用 query —— query 会进访问日志。
  // DO 只认 Worker 传过去的身份：客户端伪造 query 没用，
  // 因为这条路由根本不会把未经校验的连接放行。
  const headers = new Headers(request.headers);
  headers.set('Upgrade', 'websocket');
  headers.set('X-Chat-Name', who.name);
  headers.set('X-Chat-Account', who.account);
  headers.set('X-Chat-Admin', who.isAdmin ? '1' : '0');

  // ⚠️ WebSocket 升级请求要原样转给 DO：不能重新 new 一个 Request(url, ...)
  // 丢掉原来的连接信息，要用 new Request(request, { headers }) 保留原请求。
  return chatStub(env).fetch(new Request(request, { headers }));
}

/** POST /api/chat：发一条消息（身份和限流都在这里做） */
async function handleChatSend(env, request, ip) {
  const who = await chatRequireLogin(env, request);
  if (who.error) return who.error;

  const body = await readJson(request);
  const text = capText(String(body.text || '').trim(), CHAT_TEXT_MAX + 1);
  if (!text) return json({ ok: false, message: '消息不能为空' }, 400);
  if (Array.from(text).length > CHAT_TEXT_MAX) {
    return json({ ok: false, message: '消息太长了，最多 ' + CHAT_TEXT_MAX + ' 个字' }, 400);
  }

  // 登录用户可以顺手改昵称
  let name = who.name;
  const rawName = capText(String(body.name || '').trim(), CHAT_NAME_MAX + 1);
  if (rawName) name = rawName;

  const res = await chatStub(env).post({
    text,
    name,
    account: who.account,
    admin: who.isAdmin,
    device: who.device,
    ip: ip || '',
  });

  return json(res, res.ok ? 200 : 429);
}

/** GET /api/chat：拉历史消息 + 在线人数（页面首次加载用，之后走 WebSocket） */
async function handleChatList(env, request) {
  const who = await chatRequireLogin(env, request);
  if (who.error) return who.error;

  // listChat 按从新到旧返回；先倒成时间正序，再取最近的 CHAT_PAGE_MAX 条，
  // 前端 forEach 正序追加就能得到「旧在上、新在下」的正常聊天顺序。
  // 用 slice().reverse() 而不是 reverse()：不改动 listChat 的返回数组，读起来更安全。
  const all = await listChat(env, CHAT_MAX_KEEP);
  const ordered = all.slice().reverse().slice(-CHAT_PAGE_MAX);

  const stats = await chatStub(env).stats();

  return json({
    ok: true,
    messages: ordered.map((m) => ({
      id: m.id,
      at: Number(m.at) || 0,
      name: String(m.name || ''),
      text: String(m.text || ''),
      admin: !!m.admin,
      mine: m.who === who.who,
    })),
    online: (stats && stats.online) || 0,
    me: { name: who.name, loggedIn: true, isAdmin: who.isAdmin },
    max: CHAT_TEXT_MAX,
  });
}

/** POST /api/chat/revoke：管理员撤回一条消息 */
async function handleChatRevoke(env, request) {
  const guard = await requireAdmin(env, request);
  if (guard.error) return guard.error;

  const body = await readJson(request);
  const id = String(body.id || '').trim();
  if (!id) return json({ ok: false, message: '参数不正确' }, 400);

  const res = await chatStub(env).revoke({ id });
  return json(res, res.ok ? 200 : 400);
}

/** 管理员清空聊天室 */
async function handleChatClear(env, request) {
  const guard = await requireAdmin(env, request);
  if (guard.error) return guard.error;
  const res = await chatStub(env).clear();
  return json(res, res.ok ? 200 : 500);
}

/* ========================== 剩余更新清单 ========================== */

/**
 * 剩余更新清单：管理员登记还没上线的更新，公开可看。
 * 键 upd:<15 位时间戳>-<随机>，字典序即时间序。
 * status: pending（待处理）| deployed（已上线）| rejected（被拒绝）
 */
const UPD_PREFIX = 'upd:';
const UPD_MAX_KEEP = 100;
const UPD_TEXT_MAX = 2000;

async function listUpdates(env, limit = UPD_MAX_KEEP) {
  let keys = [];
  try {
    const r = await env.USERS.list({ prefix: UPD_PREFIX, limit });
    keys = (r && r.keys) || [];
  } catch { return []; }
  keys.sort((a, b) => (a.name < b.name ? 1 : a.name > b.name ? -1 : 0));
  const out = [];
  for (const k of keys) {
    let u = null;
    try { u = await env.USERS.get(k.name, 'json'); } catch { u = null; }
    if (!u || typeof u !== 'object') continue;
    out.push(Object.assign({ id: k.name.slice(UPD_PREFIX.length) }, u));
  }
  return out;
}

/** GET /api/updates：列表（pending 在前，decided 在后） */
async function handleUpdates(env, request) {
  const all = await listUpdates(env, UPD_MAX_KEEP);
  const pending = all.filter((u) => u.status === 'pending');
  const decided = all.filter((u) => u.status !== 'pending');
  return json({ ok: true, total: all.length, pending: pending.length, decided: decided.length, items: all.map((u) => ({
    id: u.id, text: String(u.text || ''), status: String(u.status || 'pending'),
    at: Number(u.at) || 0, decidedAt: Number(u.decidedAt) || 0, by: String(u.by || ''),
  })) });
}

/** POST /api/updates：管理员添加一条待处理更新 */
async function handleUpdateAdd(env, request) {
  const guard = await requireAdmin(env, request);
  if (guard.error) return guard.error;
  const body = await readJson(request);
  const text = capText(String(body.text || '').trim(), UPD_TEXT_MAX + 1);
  if (Array.from(text).length < 2) return json({ ok: false, message: '内容至少要 2 个字' }, 400);
  if (Array.from(text).length > UPD_TEXT_MAX) return json({ ok: false, message: '内容最多 ' + UPD_TEXT_MAX + ' 个字' }, 400);

  const now = Date.now();
  const all = await listUpdates(env, UPD_MAX_KEEP + 20);
  const lastAt = all.reduce((mx, u) => Math.max(mx, Number(u.at) || 0), 0);
  const at = Math.max(now, lastAt + 1);
  const id = String(at).padStart(15, '0') + '-' + randomHex(3);
  await env.USERS.put(UPD_PREFIX + id, JSON.stringify({ at, text, status: 'pending' }));

  const keep = [id].concat(all.map((u) => u.id));
  for (const old of keep.slice(UPD_MAX_KEEP)) {
    try { await env.USERS.delete(UPD_PREFIX + old); } catch {}
  }
  return json({ ok: true, message: '已添加', id });
}

/** POST /api/updates/decide：管理员点 ✓ 或 ✗ */
async function handleUpdateDecide(env, request) {
  const guard = await requireAdmin(env, request);
  if (guard.error) return guard.error;
  const body = await readJson(request);
  const id = String(body.id || '').trim();
  const decision = String(body.decision || '').trim();
  if (!id) return json({ ok: false, message: '缺少编号' }, 400);
  if (decision !== 'approve' && decision !== 'reject') return json({ ok: false, message: '操作不正确' }, 400);

  let u = null;
  try { u = await env.USERS.get(UPD_PREFIX + id, 'json'); } catch {}
  if (!u) return json({ ok: false, message: '找不到这条更新' }, 404);
  if (u.status !== 'pending') return json({ ok: false, message: '这条已经处理过了' }, 409);

  u.status = decision === 'approve' ? 'deployed' : 'rejected';
  u.decidedAt = Date.now();
  u.by = guard.session.username;
  await env.USERS.put(UPD_PREFIX + id, JSON.stringify(u));
  return json({ ok: true, message: u.status === 'deployed' ? '已标记为上线' : '已标记为拒绝', id, status: u.status });
}

/** POST /api/updates/delete：管理员删除一条 */
async function handleUpdateDelete(env, request) {
  const guard = await requireAdmin(env, request);
  if (guard.error) return guard.error;
  const body = await readJson(request);
  const id = String(body.id || '').trim();
  if (!id) return json({ ok: false, message: '缺少编号' }, 400);
  await env.USERS.delete(UPD_PREFIX + id);
  return json({ ok: true, message: '已删除', deleted: 1 });
}

/** POST /api/updates/clear：管理员清空全部 */
async function handleUpdateClear(env, request) {
  const guard = await requireAdmin(env, request);
  if (guard.error) return guard.error;
  const all = await listUpdates(env, UPD_MAX_KEEP + 50);
  let n = 0;
  for (const u of all) { try { await env.USERS.delete(UPD_PREFIX + u.id); n++; } catch {} }
  return json({ ok: true, message: '已清空 ' + n + ' 条', cleared: n });
}

/* ========================== 通知板块 ========================== */

/** 把时间戳格式化成「MM-DD HH:MM」（北京时间，东八区） */
function fmtCST(ts) {
  if (!ts) return '—';
  const d = new Date(Number(ts) + 8 * 3600000);
  const p2 = (x) => (x < 10 ? '0' + x : '' + x);
  return p2(d.getUTCMonth() + 1) + '-' + p2(d.getUTCDate()) + ' ' + p2(d.getUTCHours()) + ':' + p2(d.getUTCMinutes());
}

/** 取出公开公告，新的在前 */
async function listNotices(env, limit = NOTICE_MAX_KEEP) {
  let keys = [];
  try {
    const r = await env.USERS.list({ prefix: NOTICE_PREFIX, limit });
    keys = (r && r.keys) || [];
  } catch {
    return [];
  }
  keys.sort((a, b) => (a.name < b.name ? 1 : a.name > b.name ? -1 : 0));
  const out = [];
  for (const k of keys) {
    let n = null;
    try {
      n = await env.USERS.get(k.name, 'json');
    } catch {
      n = null;
    }
    if (!n || typeof n !== 'object') continue;
    out.push(Object.assign({ id: k.name.slice(NOTICE_PREFIX.length) }, n));
  }
  return out;
}

/**
 * 发一条公开公告。
 * kind: 'manual'（管理员手发）| 'maint'（维护自动发）
 * 传了 rec.id 就用这个编号（用来做「同一条消息只发一次」的幂等覆盖，
 * 比如维护到点自动结束时，多个并发请求都会来发一次，但写的键是同一个）。
 */
async function postNotice(env, rec) {
  const at = Number(rec.at) || Date.now();
  const id = rec.id ? String(rec.id) : String(at).padStart(15, '0') + '-' + randomHex(3);
  const out = {
    at,
    title: capText(String(rec.title || ''), NOTICE_TITLE_MAX),
    body: capText(String(rec.body || ''), NOTICE_BODY_MAX),
    kind: rec.kind === 'maint' ? 'maint' : 'manual',
  };
  if (rec.setBy) out.setBy = String(rec.setBy);
  // 英文副本：管理员发布时由 Workers AI 自动翻译；维护公告是固定句式，直接给英文
  if (rec.titleEn) out.title_en = capText(String(rec.titleEn), NOTICE_TITLE_MAX);
  if (rec.bodyEn) out.body_en = capText(String(rec.bodyEn), NOTICE_BODY_MAX);

  // 繁体副本：发布时用内置对照表转一次存下来，读取时直接用。
  // 比每次请求都转换更省事（公告读得比写得多），也让繁体站响应更快。
  // 只有原文和译文有明显差异时才存，纯简体字公告存一份繁体会多占一份空间。
  const tHant = toTraditional(out.title);
  const bHant = toTraditional(out.body);
  if (tHant && tHant !== out.title) out.title_hant = capText(tHant, NOTICE_TITLE_MAX);
  if (bHant && bHant !== out.body) out.body_hant = capText(bHant, NOTICE_BODY_MAX);
  await env.USERS.put(NOTICE_PREFIX + id, JSON.stringify(out));

  // 只留最近 NOTICE_MAX_KEEP 条，超出的从最旧的删
  const all = await listNotices(env, NOTICE_MAX_KEEP + 20);
  for (const old of all.slice(NOTICE_MAX_KEEP)) {
    try {
      await env.USERS.delete(NOTICE_PREFIX + old.id);
    } catch {
      /* 忽略 */
    }
  }
  return id;
}

/**
 * 个人通知归谁：登录用户按账户，未登录按设备（同一台手机/浏览器）。
 * 返回 null 表示这次请求既没登录也没设备 cookie，没地方放通知。
 */
function notifOwner(account, device) {
  if (account) return NOTIF_ACCOUNT_PREFIX + String(account).toLowerCase();
  if (device) return NOTIF_DEVICE_PREFIX + String(device);
  return null;
}

/** 取出某个人的通知，新的在前 */
async function listNotifications(env, owner, limit = NOTIF_MAX_KEEP) {
  if (!owner) return [];
  const pre = owner + ':';
  let keys = [];
  try {
    const r = await env.USERS.list({ prefix: pre, limit });
    keys = (r && r.keys) || [];
  } catch {
    return [];
  }
  keys.sort((a, b) => (a.name < b.name ? 1 : a.name > b.name ? -1 : 0));
  const out = [];
  for (const k of keys) {
    let n = null;
    try {
      n = await env.USERS.get(k.name, 'json');
    } catch {
      n = null;
    }
    if (!n || typeof n !== 'object') continue;
    out.push(Object.assign({ id: k.name.slice(pre.length) }, n));
  }
  return out;
}

/** 往某个人的通知中心塞一条 */
async function pushNotification(env, owner, rec) {
  if (!owner) return null;
  const at = Number(rec.at) || Date.now();
  const id = String(at).padStart(15, '0') + '-' + randomHex(3);
  const out = { at, text: capText(String(rec.text || ''), REPLY_MAX) };
  if (rec.ticketId) out.ticketId = String(rec.ticketId);
  if (rec.kind) out.kind = String(rec.kind);
  if (rec.title) out.title = capText(String(rec.title), NOTICE_TITLE_MAX);
  await env.USERS.put(owner + ':' + id, JSON.stringify(out));

  const all = await listNotifications(env, owner, NOTIF_MAX_KEEP + 20);
  for (const old of all.slice(NOTIF_MAX_KEEP)) {
    try {
      await env.USERS.delete(owner + ':' + old.id);
    } catch {
      /* 忽略 */
    }
  }
  return id;
}

/**
 * 从 Workers AI 的响应里挑出文本。
 *
 * 不同模型返回结构不一样，而且会随版本变：
 *   · { response: "..." }          经典 instruct
 *   · { result: { response } }     llama 某些版本
 *   · { choices: [{message:{content}}] }  OpenAI 兼容格式
 *   · 直接是字符串
 *
 * ⚠️ 这个函数之前**根本没定义**就被引用了（pickAiText(r)），
 * 导致调用第一个模型时抛 ReferenceError → 被 try 捕获 → 回退到
 * 已经下线的 m2m100 → 全部翻译失败。公告一直没有英文版就是这个原因。
 */
function pickAiText(r) {
  if (r == null) return '';
  if (typeof r === 'string') return r;

  // 直接带 response / text / output 的
  for (const k of ['response', 'text', 'output', 'translation']) {
    if (typeof r[k] === 'string' && r[k].trim()) return r[k];
  }

  // { result: ... } 递归一层
  if (r.result) {
    const inner = pickAiText(r.result);
    if (inner) return inner;
  }

  // OpenAI 兼容：choices[0].message.content / choices[0].text
  if (Array.isArray(r.choices) && r.choices.length) {
    const c = r.choices[0] || {};
    if (c.message && typeof c.message.content === 'string' && c.message.content.trim()) {
      return c.message.content;
    }
    if (typeof c.text === 'string' && c.text.trim()) return c.text;
  }

  // m2m100 风格：translations 可能是数组，也可能直接是字符串
  if (typeof r.translations === 'string' && r.translations.trim()) {
    return r.translations;
  }
  if (Array.isArray(r.translations) && r.translations.length) {
    const t = r.translations[0];
    if (typeof t === 'string' && t.trim()) return t;
    if (t && typeof t.translated_text === 'string' && t.translated_text.trim()) {
      return t.translated_text;
    }
  }

  return '';
}

/**
 * Workers AI 翻译。按顺序试：专用翻译模型 m2m100 → 通用 instruct 模型（提示词）。
 * 前一个报错（模型下线、参数不认、额度不足）就换下一个，全都不行才返回空。
 */
const AI_TRANSLATE_MODELS = [
  // 2026-10 实测：m2m100 已不可用（返回空），llama-3.1-8b 于 2026-05-30 下线，
  // llama-3.3-70b-fp8-fast 可用，所以把它排在第一位。
  {
    id: '@cf/meta/llama-3.3-70b-instruct-fp8-fast',
    kind: 'chat',
    params: { max_tokens: 1024, temperature: 0 },
    // 用 pickAiText 而不是只认 response/result：这个模型现在把文本放在别的字段里，
    // 只认那两个会一直拿到空串，表现为「翻译不出来」——公告一直没有英文版就是这个原因
    pick: (r) => pickAiText(r),
  },
  {
    id: '@cf/meta/m2m100-1.2b',
    kind: 'translate',
    params: { source_lang: 'zh', target_lang: 'en' },
    pick: (r) =>
      (Array.isArray(r.translations) && r.translations[0] && r.translations[0].translated_text) ||
      (typeof r.translations === 'string' ? r.translations : '') ||
      '',
  },
];

/** 单次送进翻译模型的字数上限，超了按句子切开分批发 */
const TRANSLATE_CHUNK = 700;

const TRANSLATE_SYSTEM =
  'You are a professional translator. Translate the user text from Chinese into natural English. ' +
  'Keep the original meaning, numbers and line breaks. Output ONLY the translation — ' +
  'no explanation, no quotes, no "Translation:" prefix.';

/** 把模型输出洗成干净译文（去掉包裹引号和 "Translation:" 前缀） */
function cleanTranslated(out) {
  let t = String(out || '').trim();
  t = t.replace(/^"([\s\S]*)"$/, '$1').trim();
  t = t.replace(/^(Translation|English)\s*[:：]\s*/i, '').trim();
  return t;
}

/**
 * 逐段翻译，返回 { text, model, errors[] }。
 * 每次失败的原因都记在 errors 里，管理端探针会把它们显示出来。
 */
/** 上一次翻译成功的模型 id。同一个 isolate 内复用，避免每次都先撞死模型 */
let aiPreferredModel = null;

async function translateRaw(env, text) {
  const errors = [];
  const ordered = aiPreferredModel
    ? AI_TRANSLATE_MODELS.slice().sort(
        (a, b) => (b.id === aiPreferredModel ? 1 : 0) - (a.id === aiPreferredModel ? 1 : 0)
      )
    : AI_TRANSLATE_MODELS;
  for (const m of ordered) {
    try {
      let params;
      if (m.kind === 'chat') {
        params = Object.assign({}, m.params, {
          messages: [
            { role: 'system', content: TRANSLATE_SYSTEM },
            { role: 'user', content: text },
          ],
        });
      } else {
        params = Object.assign({}, m.params, { text });
      }
      const r = await env.AI.run(m.id, params);
      const picked = cleanTranslated(m.pick(r || {}));
      if (picked) {
        aiPreferredModel = m.id;
        return { text: picked, model: m.id, errors };
      }
      if (aiPreferredModel === m.id) aiPreferredModel = null;
      errors.push(m.id + ': 返回内容为空');
    } catch (e) {
      if (aiPreferredModel === m.id) aiPreferredModel = null;
      errors.push(m.id + ': ' + String((e && e.message) || e).slice(0, 180));
    }
  }
  return { text: '', model: null, errors };
}

/**
 * 中文 → 英文。返回 null 表示「没翻出来」，调用方原样用中文，绝不阻塞发布。
 * 公告正文最长 2000 字，翻译模型吃不下这么长，按句子切成若干段分批发。
 */
async function translateToEnglish(env, text) {
  const src = String(text || '').trim();
  if (!src || !env.AI) return null;
  try {
    const pieces = [];
    let buf = '';
    for (const part of src.split(/(?<=[。！？!?；;\n])/)) {
      if ((buf + part).length > TRANSLATE_CHUNK && buf) {
        pieces.push(buf);
        buf = part;
      } else {
        buf += part;
      }
    }
    if (buf) pieces.push(buf);

    const out = [];
    for (const piece of pieces) {
      const r = await translateRaw(env, piece);
      out.push(r.text || piece);
    }
    const joined = out.join(' ').trim();
    if (!joined || joined === src) return null;
    return joined;
  } catch {
    return null;
  }
}

/** 自检：翻译一个小句子，把用到的模型和所有报错都吐出来（管理端排障用） */
async function probeTranslation(env) {
  if (!env.AI) return { ok: false, model: null, sample: '', errors: ['没有绑定 Workers AI（env.AI 为空）'] };
  const r = await translateRaw(env, '这是一次翻译自检。');
  return { ok: !!r.text, model: r.model, sample: r.text, errors: r.errors };
}

/**
 * 公开公告列表：任何人都能看（含维护自动消息）。
 * 分页由前端按 ?limit=&offset= 指定；不传就是第一页、每页 NOTICE_PAGE_DEFAULT 条。
 * count / total 都是「一共有多少条」，不是「这一页返回了多少条」——
 * 首页只取 notices[0]，靠它兜底不受分页影响。
 */
async function handleNotices(env, request) {
  const url = new URL(request.url);
  const rawLimit = Number(url.searchParams.get('limit'));
  const rawOffset = Number(url.searchParams.get('offset'));
  const limit = Number.isFinite(rawLimit) && rawLimit > 0
    ? Math.min(Math.floor(rawLimit), NOTICE_PAGE_MAX)
    : NOTICE_PAGE_DEFAULT;
  const offset = Number.isFinite(rawOffset) && rawOffset > 0 ? Math.floor(rawOffset) : 0;

  const lang = resolveLang(request);
  const all = await listNotices(env, NOTICE_MAX_KEEP);
  const page = all.slice(offset, offset + limit);
  return json({
    ok: true,
    count: all.length,
    total: all.length,
    limit,
    offset,
    returned: page.length,
    notices: page.map((n) => ({
      id: n.id,
      at: Number(n.at) || 0,
      //   英文站 → title_en / body_en（AI 生成）
      //   繁体站 → title_hant / body_hant（发布时用对照表转好存下的）
      //   简体站 → 原文
      // 老公告没有对应副本，就退回原文（显示简体，好过显示空白）。
      // 繁体站还要兜一层：存储里没副本的旧公告，读的时候现场转一次。
      title: String(
        (lang === 'en' && n.title_en) ||
        (lang === 'zh_hant' && (n.title_hant || toTraditional(n.title))) ||
        n.title || ''
      ),
      body: String(
        (lang === 'en' && n.body_en) ||
        (lang === 'zh_hant' && (n.body_hant || toTraditional(n.body))) ||
        n.body || ''
      ),
      kind: n.kind === 'maint' ? 'maint' : 'manual',
      translated: lang === 'en' ? !!n.title_en : lang === 'zh_hant' ? !!n.title_hant : false,
    })),
  });
}

/** 我的通知 + 我的工单（含回复）：登录按账户，未登录按设备 */
async function handleMyNotifications(env, request) {
  const now = Date.now();

  // 没有设备 cookie 就现场发一个：/notice/ 页自己的请求和 status.js 的 /api/status
  // 是同时发出的，谁先到不确定 —— 不补发的话，第一次打开通知板块会被当成「没有身份」。
  let device = deviceIdOf(request);
  let mintedDevice = null;
  if (!device) {
    mintedDevice = randomHex(16);
    device = mintedDevice;
  }

  let account = '';
  let isAdmin = false;
  try {
    const s = await getSession(env, request);
    if (s) {
      const u = await sessionUser(env, s);
      account = (u && u.username) || s.username || '';
      isAdmin = !!(u && isAdminRole(roleOf(u)));
    }
  } catch {
    account = '';
  }

  const owner = notifOwner(account, device);
  const notifications = await listNotifications(env, owner, NOTIF_MAX_KEEP);

  // 我的工单：登录用户看自己账户提交的；未登录看这台设备提交的
  const all = await listTickets(env, TICKET_MAX_KEEP);
  const mine = all.filter((t) => {
    const byAccount = account && String(t.account || '').toLowerCase() === account.toLowerCase();
    const byDevice = device && t.dev && String(t.dev) === String(device);
    return !!(byAccount || byDevice);
  });

  return json({
    ok: true,
    me: {
      loggedIn: !!account,
      username: account || null,
      isAdmin,
      // 未登录时靠设备记住，换设备/清缓存就找不到了 —— 界面上会提示
      byDevice: !account && !!device,
    },
    notifications: notifications.map((n) => ({
      id: n.id,
      at: Number(n.at) || 0,
      text: String(n.text || ''),
      title: String(n.title || ''),
      kind: String(n.kind || ''),
      ticketId: String(n.ticketId || ''),
    })),
    tickets: mine.slice(0, 30).map((t) => {
      const replies = Array.isArray(t.replies) ? t.replies : [];
      return {
        id: t.id,
        title: String(t.title || ''),
        body: String(t.body || ''),
        at: Number(t.at) || 0,
        anonymous: t.anonymous === true,
        canReply: true,
        replies: replies.slice(-30).map((r) => ({
          at: Number(r.at) || 0,
          by: r.by === 'admin' ? 'admin' : 'user',
          text: String(r.text || ''),
        })),
      };
    }),
    serverNow: now,
  }, 200, mintedDevice ? { 'Set-Cookie': deviceCookie(mintedDevice) } : undefined);
}

/** 用户回复自己的工单（历史工单也能继续聊） */
async function handleTicketReply(env, request) {
  const body = await readJson(request);
  const id = String(body.id || '').trim();
  if (!/^\d{15}-[0-9a-f]{6}$/.test(id)) {
    return json({ ok: false, message: '工单编号不正确' }, 400);
  }
  const text = capText(String(body.text || '').trim(), REPLY_MAX + 1);
  if (ticketLen(text) < REPLY_MIN) {
    return json({ ok: false, message: '请先写点什么再发送' }, 400);
  }
  if (Array.from(text).length > REPLY_MAX) {
    return json({ ok: false, message: '回复太长了，最多 ' + REPLY_MAX + ' 个字' }, 400);
  }

  const t = await env.USERS.get(TICKET_PREFIX + id, 'json');
  if (!t || typeof t !== 'object') {
    return json({ ok: false, message: '找不到这条工单' }, 404);
  }

  // 身份校验：登录用户按账户名，未登录按设备 cookie。
  // 两者都对不上就不是你的工单，不能回复（否则谁都能给别人的工单留言）。
  const device = deviceIdOf(request);
  let account = '';
  try {
    const s = await getSession(env, request);
    if (s) {
      const u = await sessionUser(env, s);
      account = (u && u.username) || s.username || '';
    }
  } catch {
    account = '';
  }
  const byAccount = account && String(t.account || '').toLowerCase() === account.toLowerCase();
  const byDevice = device && t.dev && String(t.dev) === String(device);
  if (!byAccount && !byDevice) {
    return json({ ok: false, message: '这不是你提交的工单，不能在这里回复' }, 403);
  }

  const now = Date.now();
  const replies = Array.isArray(t.replies) ? t.replies.slice() : [];
  replies.push({ at: now, by: 'user', text });
  t.replies = replies.slice(-50);
  try {
    await env.USERS.put(TICKET_PREFIX + id, JSON.stringify(t));
  } catch {
    return json({ ok: false, message: '回复没能保存，请稍后再试' }, 500);
  }
  return json({ ok: true, message: '回复已发送', at: now });
}

/** 管理员回复工单：写入回复，并给提交者发一条个人通知 */
async function handleAdminTicketReply(env, request) {
  const guard = await requireAdmin(env, request);
  if (guard.error) return guard.error;

  const body = await readJson(request);
  const id = String(body.id || '').trim();
  if (!/^\d{15}-[0-9a-f]{6}$/.test(id)) {
    return json({ ok: false, message: '工单编号不正确' }, 400);
  }
  const text = capText(String(body.text || '').trim(), REPLY_MAX + 1);
  if (ticketLen(text) < REPLY_MIN) {
    return json({ ok: false, message: '请先写点什么再发送' }, 400);
  }
  if (Array.from(text).length > REPLY_MAX) {
    return json({ ok: false, message: '回复太长了，最多 ' + REPLY_MAX + ' 个字' }, 400);
  }

  const t = await env.USERS.get(TICKET_PREFIX + id, 'json');
  if (!t || typeof t !== 'object') {
    return json({ ok: false, message: '找不到这条工单' }, 404);
  }

  const now = Date.now();
  const replies = Array.isArray(t.replies) ? t.replies.slice() : [];
  replies.push({ at: now, by: 'admin', text, account: guard.session.username });
  t.replies = replies.slice(-50);
  try {
    await env.USERS.put(TICKET_PREFIX + id, JSON.stringify(t));
  } catch {
    return json({ ok: false, message: '回复没能保存，请稍后再试' }, 500);
  }

  // 提交者能在「通知板块 → 我的消息」里看到这条回复。
  // 匿名工单也照发 —— 归属看的是记录里的 account/dev，不是控制台显示的那个名字。
  let notified = false;
  try {
    const owner = notifOwner(t.account, t.dev);
    if (owner) {
      await pushNotification(env, owner, {
        at: now,
        kind: 'ticket-reply',
        ticketId: id,
        title: '工单有新回复',
        text: '你的工单《' + String(t.title || '') + '》有新回复：' + text.slice(0, 120),
      });
      notified = true;
    }
  } catch {
    notified = false;
  }

  return json({ ok: true, message: '回复已发送', at: now, notified });
}

/** 管理员发一条公开公告 */
async function handleAdminNoticePost(env, request) {
  const guard = await requireAdmin(env, request);
  if (guard.error) return guard.error;

  const body = await readJson(request);
  const title = capText(String(body.title || '').trim(), NOTICE_TITLE_MAX + 1);
  const text = capText(String(body.body || body.content || '').trim(), NOTICE_BODY_MAX + 1);

  if (Array.from(title).length < NOTICE_TITLE_MIN) {
    return json({ ok: false, message: '标题至少要 ' + NOTICE_TITLE_MIN + ' 个字' }, 400);
  }
  if (Array.from(text).length < NOTICE_BODY_MIN) {
    return json({ ok: false, message: '正文至少要 ' + NOTICE_BODY_MIN + ' 个字' }, 400);
  }
  if (Array.from(title).length > NOTICE_TITLE_MAX) {
    return json({ ok: false, message: '标题最多 ' + NOTICE_TITLE_MAX + ' 个字' }, 400);
  }
  if (Array.from(text).length > NOTICE_BODY_MAX) {
    return json({ ok: false, message: '正文最多 ' + NOTICE_BODY_MAX + ' 个字' }, 400);
  }

  // 发布即翻译：英文站直接读 title_en / body_en。
  // 翻译失败（没绑 AI、模型报错、超时）只是没有英文副本，公告照发不误。
  const [titleEn, bodyEn] = await Promise.all([
    translateToEnglish(env, title),
    translateToEnglish(env, text),
  ]);

  const id = await postNotice(env, {
    at: Date.now(),
    title,
    body: text,
    titleEn,
    bodyEn,
    kind: 'manual',
    setBy: guard.session.username,
  });
  return json({ ok: true, message: '公告已发布', id, translated: !!titleEn });
}

/**
 * 批量补翻存量公告：把还没有英文副本的公告翻成英文存回去。
 * 一次只处理几条，前端循环调用直到 remaining 为 0 —— 单次请求不至于跑太久。
 */
async function handleAdminNoticesTranslate(env, request) {
  const guard = await requireAdmin(env, request);
  if (guard.error) return guard.error;
  // 没有 AI 也能跑：繁体副本是纯字符映射，不依赖 Workers AI。
  // 只有「补英文」这一步需要 AI，缺 AI 时那部分跳过、如实报告即可。

  const body = await readJson(request);
  if (body.probe) return json({ ok: true, probe: await probeTranslation(env) });

  const raw = Number(body.limit);
  const limit = Number.isFinite(raw) && raw > 0 ? Math.min(Math.floor(raw), 10) : 3;

  const all = await listNotices(env, NOTICE_MAX_KEEP);
  // 缺英文副本 → 要翻；缺繁体副本 → 也要补（早先的老公告没有）。
  // 两条都缺时一次请求里一起补上，免得管理员点两遍。
  const todo = all.filter((n) => {
    const needEn = !n.title_en || !n.body_en;
    const needHant = !n.title_hant || !n.body_hant;
    return needEn || needHant;
  });
  const batch = todo.slice(0, limit);

  let done = 0;
  let failed = 0;
  const errors = [];
  for (const n of batch) {
    const needEn = (!n.title_en || !n.body_en) && !!env.AI;
    const titleEn = n.title_en || (needEn ? (await translateToEnglish(env, n.title)) || '' : '');
    const bodyEn = n.body_en || (needEn ? (await translateToEnglish(env, n.body)) || '' : '');
    // 需要英文但没翻出来：**不要直接 continue** ——
    // 繁体副本是纯字符映射，跟 AI 毫无关系，AI 挂了也该照常补上。
    // 早先这里 continue 掉，导致「英文失败 = 繁体也没补」，白跑一趟。
    const enFailed = needEn && !titleEn && !bodyEn;
    if (enFailed) {
      failed++;
      // 只留一条样本就够定位问题了
      if (!errors.length) {
        const detail = await translateRaw(env, n.title || n.body || '');
        errors.push(...detail.errors.slice(0, 3));
      }
    }
    const rec = {
      at: n.at,
      title: n.title,
      body: n.body,
      kind: n.kind,
      title_en: titleEn || n.title_en || '',
      body_en: bodyEn || n.body_en || '',
    };
    // ⚠️ 繁体副本必须原样带上：这里整条记录是重写的，
    //    漏掉就会把已经生成好的 title_hant / body_hant 抹掉，
    //    繁体站那条公告会退回简体（重新走现场转换的兜底，慢且不一致）。
    // 没有的就现场用对照表补一份（纯字符映射，不消耗 AI）。
    const tHant = n.title_hant || toTraditional(rec.title);
    const bHant = n.body_hant || toTraditional(rec.body);
    if (tHant && tHant !== rec.title) rec.title_hant = tHant;
    if (bHant && bHant !== rec.body) rec.body_hant = bHant;
    if (n.setBy) rec.setBy = n.setBy;
    await env.USERS.put(NOTICE_PREFIX + n.id, JSON.stringify(rec));
    // done 只统计「真的补上了东西」的：
    // 英文失败但繁体补上了，也算有进展；两边都没动就不算。
    const gotEn = !!(rec.title_en || rec.body_en) && (!needEn || !!titleEn || !!bodyEn);
    const gotHant = !!rec.title_hant || !!rec.body_hant;
    if (!enFailed || gotHant) done++;
  }

  const remaining = Math.max(0, todo.length - done - failed);
  const noAi = !env.AI;
  return json({
    ok: true,
    message: '本轮翻译 ' + done + ' 条' + (failed ? '，' + failed + ' 条没翻出来' : '') + '，剩余 ' + remaining + ' 条'
      + (noAi ? '（未绑定 Workers AI，只补了繁体副本）' : ''),
    noAi,
    done,
    failed,
    remaining,
    errors,
  });
}

/** 管理员删公告：带 id 删一条，带 all:true 清空 */
async function handleAdminNoticeDelete(env, request) {
  const guard = await requireAdmin(env, request);
  if (guard.error) return guard.error;

  const body = await readJson(request);
  if (body.all) {
    const all = await listNotices(env, NOTICE_MAX_KEEP + 50);
    let n = 0;
    for (const x of all) {
      try {
        await env.USERS.delete(NOTICE_PREFIX + x.id);
        n++;
      } catch {
        /* 忽略 */
      }
    }
    return json({ ok: true, message: '已清空 ' + n + ' 条公告', deleted: n });
  }

  const id = String(body.id || '').trim();
  // 公告编号有两类来源，别用「纯十六进制」去卡：
  //   1) postNotice 自动生成：15 位时间戳 + '-' + 6 位十六进制随机串；
  //   2) 维护结束公告写死为 '<15位时间戳>-end000'（见 autoEndMaintenance）。
  // 早先只认 [0-9a-f]{6}，带「维护」标签的公告因为含 n 而被判成「编号不正确」。
  if (!NOTICE_ID_RE.test(id)) {
    return json({ ok: false, message: '公告编号不正确' }, 400);
  }
  // 先确认真的存在：不存在就别报「已删除」，否则前端会以为成功、
  // 把界面上那条摘掉，但实际什么都没删（比如两个管理员同时操作）。
  const existing = await env.USERS.get(NOTICE_PREFIX + id, 'json');
  if (!existing) {
    return json({ ok: false, message: '该公告不存在，可能已被删除' }, 404);
  }
  await env.USERS.delete(NOTICE_PREFIX + id);
  return json({ ok: true, message: '已删除该公告', deleted: 1, id });
}

/* ========================== 账户警告 ========================== */

/** 取出某个账户收到的警告，新的在前 */
async function listWarnings(env, account, limit = WARN_MAX_KEEP) {
  const name = String(account || '').toLowerCase();
  if (!name) return [];
  const pre = WARN_PREFIX + name + ':';
  let keys = [];
  try {
    const r = await env.USERS.list({ prefix: pre, limit });
    keys = (r && r.keys) || [];
  } catch {
    return [];
  }
  keys.sort((a, b) => (a.name < b.name ? 1 : a.name > b.name ? -1 : 0));
  const out = [];
  for (const k of keys) {
    let w = null;
    try {
      w = await env.USERS.get(k.name, 'json');
    } catch {
      w = null;
    }
    if (!w || typeof w !== 'object') continue;
    out.push(Object.assign({ id: k.name.slice(pre.length) }, w));
  }
  return out;
}

/** 给某个账户记一条警告（内容由管理员手填） */
async function pushWarning(env, account, rec) {
  const name = String(account || '').toLowerCase();
  if (!name) return null;
  const at = Number(rec.at) || Date.now();
  const id = String(at).padStart(15, '0') + '-' + randomHex(3);
  const out = { at, text: capText(String(rec.text || ''), WARN_TEXT_MAX) };
  if (rec.by) out.by = String(rec.by);
  await env.USERS.put(WARN_PREFIX + name + ':' + id, JSON.stringify(out));

  const all = await listWarnings(env, name, WARN_MAX_KEEP + 10);
  for (const old of all.slice(WARN_MAX_KEEP)) {
    try {
      await env.USERS.delete(WARN_PREFIX + name + ':' + old.id);
    } catch {
      /* 忽略 */
    }
  }
  return id;
}

/** 某个账户的警告概况：一共几条、有几条还没看到 */
async function warningState(env, account) {
  const all = await listWarnings(env, account);
  let seen = 0;
  try {
    seen = Number(await env.USERS.get(WARN_SEEN_PREFIX + String(account || '').toLowerCase())) || 0;
  } catch {
    seen = 0;
  }
  const unread = all.filter((w) => Number(w.at) > seen);
  const last = all[0] || null;
  return {
    count: all.length,
    unread: unread.length,
    seenAt: seen || null,
    last: last
      ? { at: Number(last.at) || 0, text: String(last.text || ''), by: String(last.by || '') }
      : null,
  };
}

/** 管理员给某个账户发警告（内容管理员自己填） */
async function handleAdminWarn(env, request) {
  const guard = await requireAdmin(env, request);
  if (guard.error) return guard.error;

  const body = await readJson(request);
  const username = String(body.username || '').trim();
  const text = capText(String(body.text || body.message || '').trim(), WARN_TEXT_MAX + 1);

  if (!username) return json({ ok: false, message: '缺少用户名' }, 400);
  if (Array.from(text).length < WARN_TEXT_MIN) {
    return json({ ok: false, message: '请填写警告内容' }, 400);
  }
  if (Array.from(text).length > WARN_TEXT_MAX) {
    return json({ ok: false, message: '警告内容最多 ' + WARN_TEXT_MAX + ' 个字' }, 400);
  }

  const user = await getUser(env, username);
  if (!user) return json({ ok: false, message: '找不到这个账户' }, 404);
  const perm = canManageAccount(guard.user, user);
  if (!perm.ok) return perm.res;

  const now = Date.now();
  await pushWarning(env, user.username, { at: now, text, by: guard.session.username });

  // 同时放进「通知板块 → 我的消息」，弹窗关掉以后还能回头看到
  try {
    await pushNotification(env, notifOwner(user.username, null), {
      at: now,
      kind: 'warn',
      title: '账户警告',
      text,
    });
  } catch {
    /* 通知发不出去不影响警告本身 */
  }

  return json({ ok: true, message: '已警告账户 ' + user.username, username: user.username, warnedAt: now });
}

/** 当前用户确认「我知道了」，之后不再弹这个警告 */
async function handleWarningsSeen(env, request) {
  const session = await getSession(env, request);
  if (!session) return json({ ok: false, message: '请先登录', needLogin: true }, 401);
  const user = await sessionUser(env, session);
  const name = String((user && user.username) || session.username || '').toLowerCase();
  if (!name) return json({ ok: false, message: '请先登录', needLogin: true }, 401);
  const now = Date.now();
  try {
    await env.USERS.put(WARN_SEEN_PREFIX + name, String(now));
  } catch {
    return json({ ok: false, message: '没能记录，请稍后再试' }, 500);
  }
  return json({ ok: true, message: '已确认', seenAt: now });
}

/* ========================== 管理员控制台 ========================== */

/** 要求当前会话是管理员，否则返回 null */
async function requireAdmin(env, request) {
  const session = await getSession(env, request);
  if (!session) return { error: json({ ok: false, message: '请先登录', needLogin: true }, 401) };
  const user = await sessionUser(env, session);
  if (!user || !isAdminRole(roleOf(user))) {
    return { error: json({ ok: false, message: '无权访问，仅管理员可用' }, 403) };
  }
  // 被同时标记为封禁的管理员也不能进后台，避免「封禁了却还能管理」
  if (banState(user, Date.now()).banned) {
    return { error: json({ ok: false, message: '该账户已被封禁' }, 403) };
  }
  return { session, user, role: roleOf(user) };
}

/** 要求主管理员（副管理员不能做权限变更类操作） */
async function requireSuperAdmin(env, request) {
  const guard = await requireAdmin(env, request);
  if (guard.error) return guard;
  if (guard.role !== 'super') {
    return { error: json({ ok: false, message: '只有主管理员可以进行此操作' }, 403) };
  }
  return guard;
}

/** 列出全部账户（给控制台用）。不返回任何密码字段 */
async function handleAdminUsers(env, request) {
  const guard = await requireAdmin(env, request);
  if (guard.error) return guard.error;

  // 账户列表：limit 从 1000 降到 200。
  // 每个账户要 get 一次读详情，1000 个就是 1000 次子请求 ——
  // 付费版上限正好 1000、免费版只有 50，会直接打爆。
  // 200 是「一般站点够用 + 不会超限」的折中；超过 200 个账户时
  // 控制台只会列前 200 个，但这个量级已经该上数据库了。
  const list = await env.USERS.list({ prefix: 'user:', limit: 200 });

  // 警告次数：一次 list 把所有警告的键拿出来按账户归组，
  // 比「每个用户读一次」省很多（KV 免费额度有限）。
  const warnStats = {};
  try {
    const wr = await env.USERS.list({ prefix: WARN_PREFIX, limit: 1000 });
    for (const k of (wr && wr.keys) || []) {
      const rest = k.name.slice(WARN_PREFIX.length);
      const i = rest.lastIndexOf(':');
      if (i < 0) continue;
      const acc = rest.slice(0, i);
      const at = Number(rest.slice(i + 1, i + 16)) || 0;
      const g = warnStats[acc] || (warnStats[acc] = { count: 0, lastAt: 0 });
      g.count++;
      if (at > g.lastAt) g.lastAt = at;
    }
  } catch {
    /* 数不出来就当没有 */
  }

  const users = [];
  for (const k of list.keys) {
    const u = await env.USERS.get(k.name, 'json');
    if (!u) continue;
    const st = accountStatus(u);
    const ws = warnStats[String(u.username || '').toLowerCase()] || { count: 0, lastAt: 0 };
    users.push({
      username: u.username,
      email: u.email || '',
      isAdmin: !!u.isAdmin,
      verified: !!u.verified,
      isTrial: !!u.isTrial,
      createdAt: u.createdAt || null,
      state: st.state,
      label: st.label,
      days: st.days,
      role: roleOf(u),
      banned: banState(u, Date.now()).banned,
      banFrom: u.banFrom || null,
      banUntil: u.banUntil || null,
      banPermanent: !!u.banned && !u.banUntil,
      banRemainingMs: banState(u, Date.now()).remainingMs || null,
      bannedAt: u.bannedAt || null,
      banReason: u.banReason || null,
      // 管理员内部备注（用户看不到），与 banReason 分开
      banNote: u.banNote || null,
      // 注册来源：国家代码（管理员用来判断这个号从哪来）
      regCountry: u.regCountry || null,
      regIp: u.regIp || null,
      // 账户在控制台选的地区偏好（和注册国家是两回事）
      prefRegion: u.prefRegion || null,
      // 警告次数与最后一次警告时间（控制台每行显示）
      warnCount: ws.count,
      lastWarnAt: ws.lastAt || null,
    });
  }
  // 管理员在前，其余按创建时间倒序
  users.sort((a, b) => (b.isAdmin ? 1 : 0) - (a.isAdmin ? 1 : 0) || (b.createdAt || 0) - (a.createdAt || 0));

  const stats = {
    total: users.length,
    active: users.filter((u) => u.state === 'active').length,
    trial: users.filter((u) => u.state === 'trial').length,
    blocked: users.filter((u) => u.state === 'blocked').length,
    banned: users.filter((u) => u.state === 'banned').length,
  };

  // 注销通知：管理员点「已读」前一直累积
  let deletions = [];
  try {
    deletions = (await env.USERS.get(NOTICE_KEY, 'json')) || [];
  } catch {
    deletions = [];
  }
  if (!Array.isArray(deletions)) deletions = [];

  return json({
    ok: true,
    users,
    stats,
    notices: {
      deletions,
      count: deletions.length,
      latestAt: deletions.length ? deletions[0].at : null,
    },
    maintenance: Object.assign(maintenanceState(await getMaintenance(env), Date.now()), {
      // 控制台要用它渲染「页面维护」的勾选框：服务端是这张表唯一的主人，
      // 前端只负责显示和把勾选结果发回来。
      pageList: MAINT_PAGES,
    }),
  });
}

/**
 * 管理员点「已读」：删除注销通知。
 * 之后再有人注销，会重新累积出新的通知。
 */
async function handleAdminNoticesRead(env, request) {
  const guard = await requireAdmin(env, request);
  if (guard.error) return guard.error;

  let count = 0;
  try {
    const cur = (await env.USERS.get(NOTICE_KEY, 'json')) || [];
    count = Array.isArray(cur) ? cur.length : 0;
  } catch {
    count = 0;
  }
  await env.USERS.delete(NOTICE_KEY);

  return json({ ok: true, message: '已清空 ' + count + ' 条注销通知', cleared: count });
}

/* ========================== 维护时间 ========================== */

/** 维护时段存放的 KV 键 */
/** 找回密码：邮箱验证码有效期（秒） */
const RECOVER_TTL = 10 * 60;

/** 恢复代码里随机段的长度 */
const RECOVER_RAND_LEN = 32;

/** 维护期间「工作人员预览」通行证 Cookie 名 */
const MAINT_PASS_COOKIE = 'maintpass';

const MAINT_KEY = 'config:maintenance';

/** 维护时段最长允许 30 天，防止误填出一个「永久维护」 */
const MAINT_MAX_MS = 30 * 86400000;

/**
 * 可以被「页面维护」单独关掉的页面。
 * ⚠️ 故意**不含「联系我们」**：那个页面是所有人（尤其被封禁的人）唯一的联系通道，
 *    status.js 也硬性规定它永远不弹任何弹窗，所以这里不提供这个选项，
 *    免得管理员勾了却看不出任何效果。
 * id 是稳定标识（存进 KV 的就是它），name 只用来显示。
 * 这张表是唯一来源：控制台用它渲染勾选框，导航页用它把入口标成 Offline。
 */
const MAINT_PAGES = [
  { id: 'home', name: '主站首页', nameEn: 'Home', path: '/' },
  { id: 'aboutus', name: '关于项目组', nameEn: 'About us', path: '/aboutus' },
  { id: 'credits', name: '鸣谢名单', nameEn: 'Credits', path: '/credits' },
  { id: 'time', name: '北京时间', nameEn: 'Beijing Time', path: '/time' },
  { id: 'guide', name: '导航页', nameEn: 'Directory', path: '/guide' },
  { id: 'notice', name: '通知板块', nameEn: 'Notices', path: '/notice' },
  { id: 'sponsorship', name: '赞助', nameEn: 'Sponsorship', path: '/sponsorship' },
  { id: 'file', name: '资源库', nameEn: 'Files', path: '/file' },
  { id: 'login', name: '登录 / 注册', nameEn: 'Log in / Sign up', path: '/login' },
  { id: 'console', name: '控制台', nameEn: 'Console', path: '/console' },
  { id: 'chat', name: '聊天室', nameEn: 'Chat Room', path: '/chat' },
  { id: 'updates', name: '剩余更新清单', nameEn: 'Pending Updates', path: '/updates' },
];

const MAINT_PAGE_IDS = MAINT_PAGES.map((p) => p.id);

/** 洗干净前端传来的页面 id 列表：只留认识的、去重、按 MAINT_PAGES 的顺序排 */
function cleanMaintPages(input) {
  if (!Array.isArray(input)) return [];
  const set = new Set(input.map((x) => String(x || '').trim()));
  return MAINT_PAGE_IDS.filter((id) => set.has(id));
}

/** 读取维护时段；没设置或数据损坏时返回 null */
async function getMaintenance(env) {
  let m = null;
  try {
    m = await env.USERS.get(MAINT_KEY, 'json');
  } catch {
    m = null;
  }
  if (!m || typeof m.start !== 'number' || typeof m.end !== 'number') return null;
  if (!(m.end > m.start)) return null;
  // 维护结束后**整条配置连同访问密钥一起销毁**（密钥只在这一轮维护里有效）
  if (Date.now() >= m.end) {
    try {
      await env.USERS.delete(MAINT_KEY);
    } catch {
      /* 忽略 */
    }
    // 到点自动结束也要往通知板块说一声（以前只有「手动清除」才会发）。
    // 编号由结束时间决定，所以并发请求同时来发也只会留下一条。
    try {
      await postNotice(env, {
        id: String(m.end).padStart(15, '0') + '-end000',
        at: Date.now(),
        kind: 'maint',
        title: '维护已结束',
        body: '维护时段已到，站点已恢复正常，感谢等待。',
        titleEn: 'Maintenance finished',
        bodyEn: 'The maintenance window has ended and the site is back to normal. Thanks for waiting.',
        setBy: m.setBy || '',
      });
    } catch {
      /* 公告发不出去不影响维护状态 */
    }
    return null;
  }
  return {
    start: m.start,
    end: m.end,
    key: typeof m.key === 'string' && m.key ? m.key : null,
    // 空数组 = 全站维护；老记录没有 pages 字段，等价于全站，行为和以前完全一样
    pages: cleanMaintPages(m.pages),
    setBy: m.setBy || null,
    setAt: m.setAt || null,
  };
}

/**
 * 把维护时段换算成「此刻是否在维护中」。
 *   active     —— 现在正处于 [start, end) 之内
 *   pages      —— 受影响的页面 id；**空数组 = 全站**
 *   scope      —— 'all'（全站）或 'pages'（只维护勾选的那几个）
 *   startsInMs —— 还没开始，距离开始还有多久
 *   remainingMs—— 维护中，距离结束还有多久（到点自动关弹窗）
 */
function maintenanceState(m, now) {
  if (!m) {
    return {
      set: false, active: false, start: null, end: null, remainingMs: null,
      startsInMs: null, ended: false, keySet: false, pages: [], scope: 'all',
    };
  }
  const active = now >= m.start && now < m.end;
  const pages = cleanMaintPages(m.pages);
  return {
    set: true,
    active,
    start: m.start,
    end: m.end,
    remainingMs: active ? Math.max(0, m.end - now) : null,
    startsInMs: now < m.start ? m.start - now : null,
    ended: now >= m.end,
    setBy: m.setBy,
    setAt: m.setAt,
    // 只告诉前端「设了密钥」，密钥本身永远不下发
    keySet: !!(m.key && String(m.key).length),
    pages,
    scope: pages.length ? 'pages' : 'all',
  };
}

/** 设置或清除维护时段（仅管理员） */
async function handleAdminMaintenance(env, request) {
  const guard = await requireAdmin(env, request);
  if (guard.error) return guard.error;

  const body = await readJson(request);
  const now = Date.now();

  // 清除
  if (body.clear) {
    // 只有真的撤销了一次维护才发公告，避免空点「清除」刷屏
    const before = await getMaintenance(env);
    await env.USERS.delete(MAINT_KEY);
    if (before) {
      try {
        await postNotice(env, {
          at: now,
          kind: 'maint',
          title: '维护已结束',
          body: '站点维护已结束，服务已恢复正常，感谢等待。',
          titleEn: 'Maintenance finished',
          bodyEn: 'Maintenance is over and service has been restored. Thanks for waiting.',
          setBy: guard.session.username,
        });
      } catch {
        /* 公告发不出去不影响清除维护 */
      }
    }
    return json({ ok: true, message: '已清除维护时间', maintenance: maintenanceState(null, now) });
  }

  const start = Number(body.start);
  const end = Number(body.end);
  if (!Number.isFinite(start) || !Number.isFinite(end)) {
    return json({ ok: false, message: '请选择开始时间和结束时间' }, 400);
  }
  if (end <= start) {
    return json({ ok: false, message: '结束时间必须晚于开始时间' }, 400);
  }
  if (end - start > MAINT_MAX_MS) {
    return json({ ok: false, message: '维护时段最长 30 天' }, 400);
  }

  // 访问密钥：给工作人员在维护期间预览站点用；留空则不设。
  // 页面范围：body.pages 是数组就按它来（空数组 = 全站）；没传这个字段就沿用原来的，
  // 免得「改个时间」把已勾好的页面悄悄清成全站。
  let old = null;
  const needOld = body.keepKey || body.pages === undefined;
  if (needOld) old = await getMaintenance(env);

  const rawKey = body.key === undefined ? null : String(body.key).trim();
  let key = null;
  if (rawKey) {
    if (rawKey.length < 4 || rawKey.length > 64) {
      return json({ ok: false, message: '访问密钥长度需在 4–64 个字符之间' }, 400);
    }
    key = rawKey;
  } else if (body.keepKey) {
    // 只改时间段、不填密钥 → 沿用原来的
    key = old && old.key ? old.key : null;
  }

  const pages = body.pages === undefined ? (old ? old.pages : []) : cleanMaintPages(body.pages);

  const m = { start, end, setBy: guard.session.username, setAt: now };
  if (key) m.key = key;
  if (pages.length) m.pages = pages;
  await env.USERS.put(MAINT_KEY, JSON.stringify(m));

  const st = maintenanceState(m, now);
  const human = st.active ? '维护已开始' : '维护将于稍后自动开始';
  const scopeText = pages.length ? '，范围：' + pages.map(pageName).join('、') : '，范围：全站';

  // 维护也往通知板块发一条，用户不用等到点开某个页面才知道
  try {
    const scopeName = pages.length ? '（' + pages.map(pageName).join('、') + '）' : '（全站）';
    const scopeEn = pages.length
      ? ' (' + pages.map(pageNameEn).join(', ') + ')'
      : ' (whole site)';
    await postNotice(env, {
      at: now,
      kind: 'maint',
      title: st.active ? '站点正在维护' : '维护公告',
      body: st.active
        ? '站点正在维护中' + scopeName + '，预计 ' + fmtCST(end) + ' 结束。'
        : '站点将于 ' + fmtCST(start) + ' 开始维护' + scopeName + '，预计 ' + fmtCST(end) + ' 结束。',
      titleEn: st.active ? 'Site under maintenance' : 'Maintenance scheduled',
      bodyEn: st.active
        ? 'The site is under maintenance' + scopeEn + ', expected to finish at ' + fmtCST(end) + '.'
        : 'The site will be under maintenance from ' + fmtCST(start) + scopeEn + ', expected to finish at ' + fmtCST(end) + '.',
      setBy: guard.session.username,
    });
  } catch {
    /* 公告发不出去不影响维护本身 */
  }

  return json({ ok: true, message: '维护时间已设置（' + human + scopeText + '）', maintenance: st });
}

/** 页面 id → 中文名（不认识就原样返回，方便排查） */
function pageNameEn(id) {
  const p = MAINT_PAGES.find((x) => x.id === id);
  return p ? p.nameEn : String(id || '');
}

function pageName(id) {
  const p = MAINT_PAGES.find((x) => x.id === id);
  return p ? p.name : String(id);
}

/**
 * 激活 / 取消激活账户。
 * 激活 = 把 verified 置为 true，也就是「完成了电子邮件验证」。
 */
async function handleAdminActivate(env, request) {
  const guard = await requireAdmin(env, request);
  if (guard.error) return guard.error;

  const body = await readJson(request);
  const username = String(body.username || '').trim().toLowerCase();
  const activate = body.activate !== false;

  if (!username) return json({ ok: false, message: '缺少用户名' }, 400);

  const user = await getUser(env, username);
  const perm = canManageAccount(guard.user, user);
  if (!perm.ok) return perm.res;

  user.verified = activate;
  if (activate && !user.activatedAt) user.activatedAt = Date.now();
  if (activate) user.activatedBy = guard.session.username;
  await putUser(env, user);

  return json({
    ok: true,
    message: activate ? '已激活账户 ' + username : '已取消激活 ' + username,
    username,
    account: accountStatus(user),
  });
}

/**
 * 续期试用：把试用起点重置为现在，等于重新给 7 天。
 */
async function handleAdminExtend(env, request) {
  const guard = await requireAdmin(env, request);
  if (guard.error) return guard.error;

  const body = await readJson(request);
  const username = String(body.username || '').trim().toLowerCase();
  if (!username) return json({ ok: false, message: '缺少用户名' }, 400);

  const user = await getUser(env, username);
  const perm = canManageAccount(guard.user, user);
  if (!perm.ok) return perm.res;

  const days = Math.min(365, Math.max(1, Number(body.days) || TRIAL_DAYS));
  user.trialStart = Date.now();
  user.trialDays = days;
  await putUser(env, user);

  return json({
    ok: true,
    message: `已为 ${username} 重置 ${days} 天试用期`,
    username,
    account: accountStatus(user),
  });
}

/* ========================== 封禁 / 解封 ========================== */

/**
 * 封禁或解封账户。
 * 封禁后会立刻踢掉该账户的所有会话，于是他再登录时就会看到「You are banned」。
 */
async function handleAdminBan(env, request) {
  const guard = await requireAdmin(env, request);
  if (guard.error) return guard.error;

  const body = await readJson(request);
  const username = String(body.username || '').trim().toLowerCase();
  const banned = body.banned !== false;

  if (!username) return json({ ok: false, message: '缺少用户名' }, 400);

  const user = await getUser(env, username);
  const perm = canManageAccount(guard.user, user);
  if (!perm.ok) return perm.res;

  const now = Date.now();
  let human = '';

  if (!banned) {
    // 解封：清掉全部封禁字段
    delete user.banned;
    delete user.banFrom;
    delete user.banUntil;
    delete user.bannedAt;
    delete user.bannedBy;
    delete user.banReason;
    delete user.banNote;
    delete user.banAsn;
    delete user.banOrg;
    delete user.banIp;
    human = '已解封账户 ' + username;
  } else {
    // 起止时间：可只给结束时间（从现在开始），也可给未来开始时间
      let from = Number(body.from) || 0;
      let until = Number(body.until) || 0;

      // 时间戳范围校验：超出 JS Date 能表示的范围（约 ±8.64e15）会让
      // 服务端存下非法值、前端 new Date() 抛 RangeError，整个封禁弹窗渲染失败。
      // 这里限定在 2020-01-01 ~ 2200-01-01 之间，足够覆盖任何正常用法。
      const TS_MIN = Date.UTC(2020, 0, 1);
      const TS_MAX = Date.UTC(2200, 0, 1);
      const tsOk = (v) => Number.isFinite(v) && v >= TS_MIN && v <= TS_MAX;
      if (from && !tsOk(from)) {
        return json({ ok: false, message: '封禁开始时间不在合理范围内' }, 400);
      }
      if (until && !tsOk(until)) {
        return json({ ok: false, message: '封禁结束时间不在合理范围内' }, 400);
      }

      // 结束时间必须晚于开始时间。
      // 必须放在「时钟修正」之前，否则非法输入会被悄悄夹成 1 秒而不报错。
      if (until && from && until <= from) {
    return json({ ok: false, message: '封禁结束时间必须晚于开始时间' }, 400);
      }

      // 起止时间都在过去 → 这条封禁一建立就已过期，等于没封。
      // 分开判断，好给出准确原因（原来统一报「结束必须晚于开始」，误导管理员）。
      if (until && until <= now) {
        return json({ ok: false, message: '封禁结束时间已经过去，请选择未来的时间' }, 400);
      }
      // 只给了开始时间而且还在过去：语义不明（是「从现在起永久封」还是「补一个历史封禁」？）。
      // 按「从现在起永久封」处理会更危险 —— 管理员可能只想补个记录。
      // 这里明确要求：要么开始时间在未来，要么干脆不填开始时间。
      if (from && from < now - 60000 && !until) {
        return json({
          ok: false,
          message: '开始时间已过去。若要「从现在起永久封禁」，请把开始时间留空',
        }, 400);
      }

      // 客户端时钟可能比服务端快/慢几秒。开始时间就在此刻附近时按服务端时间算，
      // 否则用户点「立即封禁」会被误判成「已排期」。结束时间用「时长」推算，
      // 不受时钟偏差影响；真正排到未来的封禁则原样保留。
      const NEAR = 5 * 60 * 1000;
      if (from && Math.abs(from - now) < NEAR) {
        if (until) until = now + Math.max(1000, until - from);
        from = now;
      }

    if (until && until <= Math.max(from || now, now)) {
      return json({ ok: false, message: '封禁结束时间必须晚于开始时间' }, 400);
    }

    user.banned = true;
    user.bannedAt = now;
    user.bannedBy = guard.session.username;
    if (from) user.banFrom = from; else delete user.banFrom;
    if (until) user.banUntil = until; else delete user.banUntil;

    // ---- 两套文本，用途不同，别混 ----
    //   banReason：显示给**被封的用户**看（弹窗里那句「封禁理由：xxx」）
    //   banNote  ：只给**管理员**看的内部备注（用户完全看不到）
    //
    // banReason 留空时不要抹掉原值 —— 尤其是 'proxy' 这种系统标记：
    // 管理员只是想延长封禁时间、理由留空，抹掉后 VPN 被封的用户
    // 会从「检测到VPN」退化成普通「账户异常」提示。
    // 要清空得显式传 clearReason: true。
    if (body.clearReason === true) {
      if (user.banReason && user.banReason !== 'proxy') delete user.banReason;
    }
    const reason = String(body.reason || '').trim().slice(0, 200);
    if (reason) user.banReason = reason;

    // 内部备注同理：留空保持原样，避免「延长封禁就把备注清空」
    if (body.clearNote === true) delete user.banNote;
    const note = String(body.note || '').trim().slice(0, 500);
    if (note) user.banNote = note;

    const st = banState(user, now);
    if (st.pending) {
      human = '已排期：' + username + ' 将从 ' + fmtShortTime(from) + ' 起被封禁'
        + (until ? '，至 ' + fmtShortTime(until) + ' 自动解封' : '');
    } else if (until) {
      human = '已封禁 ' + username + '，至 ' + fmtShortTime(until) + ' 自动解封';
    } else {
      human = '已永久封禁 ' + username;
    }
  }
  await putUser(env, user);

  // 立即生效：踢掉该账户所有会话，他重新登录就会看到提示
  const st2 = banState(user, now);
  let kicked = 0;
  if (st2.banned) kicked = await deleteUserSessions(env, username);

  return json({
    ok: true,
    message: human,
    username,
    kicked,
    account: accountStatus(user),
  });
}

/* ========================== 管理员权限（主 / 副） ========================== */

/**
 * 设置或解除「副管理员」。
 * 只有主管理员能做；主管理员自己的权限不能改；被封禁的账户不能提升。
 * 副管理员不能解除别的副管理员 —— 这一点由「必须主管理员」天然保证。
 */
async function handleAdminRole(env, request) {
  const guard = await requireSuperAdmin(env, request);
  if (guard.error) return guard.error;

  const body = await readJson(request);
  const username = String(body.username || '').trim().toLowerCase();
  const makeSub = body.admin !== false;

  if (!username) return json({ ok: false, message: '缺少用户名' }, 400);

  const user = await getUser(env, username);
  if (!user) return json({ ok: false, message: '账户不存在' }, 404);

  const tr = roleOf(user);
  if (tr === 'super') {
    return json({ ok: false, message: '主管理员权限不可更改' }, 400);
  }
  if (makeSub && banState(user, Date.now()).banned) {
    return json({ ok: false, message: '该账户已被封禁，请先解封再设为管理员' }, 400);
  }

  if (makeSub) {
    user.role = 'sub';
    user.isAdmin = true;
    user.grantedBy = guard.session.username;
    user.grantedAt = Date.now();
  } else {
    delete user.role;
    delete user.grantedBy;
    delete user.grantedAt;
    user.isAdmin = false;
    // 被降级后回到普通账户：如果从没验证过邮箱，就是一个试用账户
    if (!user.isTrial && !user.verified && !user.trialStart) user.trialStart = Date.now();
  }
  await putUser(env, user);

  return json({
    ok: true,
    message: makeSub ? '已设为副管理员：' + username : '已解除管理员权限：' + username,
    username,
    role: roleOf(user),
    account: accountStatus(user),
  });
}

/* ========================== 修改用户名 / 密码 ========================== */

/** 修改类验证码有效期（秒） */
const CHANGECODE_TTL = 10 * 60;

const CHANGE_LABEL = { username: '用户名', password: '密码' };

/** 从 Cookie 里取出当前会话 token */
function sessionToken(request) {
  const cookie = request.headers.get('Cookie') || '';
  const m = cookie.match(/(?:^|;\s*)session=([a-f0-9]{64})/);
  return m ? m[1] : null;
}

/** 修改用户名 / 密码的通用前置校验 */
async function changeGuard(env, request) {
  const session = await getSession(env, request);
  if (!session) return { error: json({ ok: false, message: '请先登录', needLogin: true }, 401) };
  const user = await sessionUser(env, session);
  if (!user) return { error: json({ ok: false, message: '账户不存在' }, 404) };
  if (banState(user, Date.now()).banned) {
    return { error: json({ ok: false, message: '该账户已被封禁' }, 403) };
  }
  if (!user.email) {
    return { error: json({ ok: false, message: '该账户没有绑定邮箱，无法通过邮箱验证' }, 400) };
  }
  return { session, user };
}

/**
 * 第一步：校验新值，然后发一封确认邮件。
 * 密码在这一步就哈希好，避免明文躺在 KV 里。
 */
async function handleChangeRequest(env, request) {
  const g = await changeGuard(env, request);
  if (g.error) return g.error;
  const { user } = g;

  const body = await readJson(request);
  const field = String(body.field || '');
  if (field !== 'username' && field !== 'password') {
    return json({ ok: false, message: '不支持的修改类型' }, 400);
  }

  const rec = { field, tries: 0 };

  if (field === 'username') {
    if (roleOf(user) === 'super') {
      return json({ ok: false, message: '主管理员账户不可修改用户名' }, 403);
    }
    const newName = String(body.value || '').trim().toLowerCase();
    if (!/^[a-z0-9_-]{3,20}$/.test(newName)) {
      return json({ ok: false, message: '用户名需 3-20 位，仅字母数字下划线连字符' }, 400);
    }
    // 用运行时保留名（含密钥里的管理员 / 试用账户名），不能只用静态 RESERVED
    if (reservedNames(env).has(newName)) {
      return json({ ok: false, message: '该用户名为系统保留，请换一个' }, 400);
    }
    if (newName === user.username) {
      return json({ ok: false, message: '新用户名与当前用户名相同' }, 400);
    }
    if (await getUser(env, newName)) {
      return json({ ok: false, message: '该用户名已被占用' }, 400);
    }
    rec.newUsername = newName;
  } else {
    const pw = String(body.value || '');
    if (pw.length < 6) return json({ ok: false, message: '密码至少 6 位' }, 400);
    if (pw.length > 128) return json({ ok: false, message: '密码过长' }, 400);
    rec.salt = randomHex(16);
    rec.hash = await hashPassword(pw, rec.salt);
    // 临时留在确认码记录里（10 分钟后随记录一起过期），
    // 用于确认成功后顺手刷新恢复代码 —— 只在这一个流程里短暂存在
    rec.plain = pw;
  }

  // 冷却：同一账户 60 秒内只能发一次
  const ck = 'changecooldown:' + user.username;
  if (await env.USERS.get(ck)) {
    return json({ ok: false, message: '确认码刚发过，请稍后再试或查看邮箱' }, 429);
  }

  const code = String(Math.floor(100000 + Math.random() * 900000));
  rec.code = code;
  await env.USERS.put('changecode:' + user.username, JSON.stringify(rec), { expirationTtl: CHANGECODE_TTL });
  await env.USERS.put(ck, '1', { expirationTtl: CODE_COOLDOWN });

  const what = CHANGE_LABEL[field];
  const detail =
    field === 'username'
      ? `新用户名：<b style="color:#00ff8c">${rec.newUsername}</b>`
      : '新密码已在提交时记录（本邮件不会显示密码内容）';

  const sent = await sendMail(
    env,
    user.email,
    `【zrfeng.top】修改${what}确认`,
    `<div style="font-family:system-ui,-apple-system,'PingFang SC','Microsoft YaHei',sans-serif;padding:24px;background:#050807;color:#e8f5ee">
       <h2 style="color:#00ff8c;margin:0 0 12px">修改${what}确认</h2>
       <p style="color:#a9c6b8;margin:0 0 8px">账户 <b style="color:#00ff8c">${user.username}</b> 正在申请修改${what}。</p>
       <p style="color:#a9c6b8;margin:0 0 16px">${detail}</p>
       <p style="color:#a9c6b8;margin:0 0 8px">确认码：</p>
       <p style="font-size:30px;letter-spacing:8px;font-weight:700;color:#00ff8c;margin:0 0 18px">${code}</p>
       <p style="color:#7fa893;font-size:13px;margin:0">10 分钟内有效。</p>
       <p style="color:#5c7a6b;font-size:12px;margin:16px 0 0">如果这不是你本人操作，请忽略本邮件，${what}不会有任何变化。</p>
     </div>`
  );
  if (!sent.ok) return json({ ok: false, message: sent.message }, 502);

  return json({
    ok: true,
    message: `确认码已发送到 ${maskEmail(user.email)}`,
    needCode: true,
    field,
  });
}

/** 第二步（二次确认）：凭邮件里的确认码真正修改 */
async function handleChangeConfirm(env, request) {
  const g = await changeGuard(env, request);
  if (g.error) return g.error;
  const { user } = g;

  const body = await readJson(request);
  const field = String(body.field || '');
  const input = String(body.code || '').trim();
  if (field !== 'username' && field !== 'password') {
    return json({ ok: false, message: '不支持的修改类型' }, 400);
  }
  if (!/^\d{6}$/.test(input)) return json({ ok: false, message: '请输入 6 位确认码' }, 400);

  const rec = await env.USERS.get('changecode:' + user.username, 'json');
  if (!rec || rec.field !== field) {
    return json({ ok: false, message: '确认码已过期，请重新获取' }, 400);
  }
  if (rec.tries >= 5) {
    await env.USERS.delete('changecode:' + user.username);
    return json({ ok: false, message: '尝试次数过多，请重新获取确认码' }, 400);
  }
  if (String(input) !== String(rec.code)) {
    rec.tries = (rec.tries || 0) + 1;
    await env.USERS.put('changecode:' + user.username, JSON.stringify(rec), { expirationTtl: CHANGECODE_TTL });
    return json({ ok: false, message: '确认码不正确' }, 400);
  }

  const token = sessionToken(request);

  if (field === 'username') {
    const newName = rec.newUsername;
    // 再查一次：这十分钟里可能被别人抢注了
    if (await getUser(env, newName)) {
      return json({ ok: false, message: '该用户名刚被占用，请重新发起修改' }, 409);
    }
    const oldName = user.username;
    user.username = newName;
    await env.USERS.delete('user:' + oldName);
    await putUser(env, user); // 写 user:<新名> 与 email:<邮箱> → 新名

    // 让当前这台设备的会话跟到新名字，其它设备上的会话失效（它们的用户名已不存在）
    if (token) {
      const s = await env.USERS.get('session:' + token, 'json');
      if (s) {
        s.username = newName;
        await env.USERS.put('session:' + token, JSON.stringify(s));
      }
    }
    const kicked = await deleteUserSessions(env, oldName, token);
    await env.USERS.delete('changecode:' + oldName);
    await env.USERS.delete('changecooldown:' + oldName);

    return json({
      ok: true,
      field,
      message: `用户名已修改为 ${newName}`,
      username: newName,
      kicked,
    });
  }

  // 改密码：只踢掉其它设备，当前这台继续用
  user.salt = rec.salt;
  user.hash = rec.hash;
  if (field === 'password' && rec.plain) {
    // 手上有新密码明文，顺手把恢复代码刷新
    user.recoveryCode = await makeRecoveryCode(user, rec.plain);
  }
  user.passwordChangedAt = Date.now();
  await putUser(env, user);
  await env.USERS.delete('changecode:' + user.username);
  const kicked = await deleteUserSessions(env, user.username, token);

  return json({
    ok: true,
    field,
    message: kicked > 0 ? `密码已修改，其它 ${kicked} 台设备已登出` : '密码已修改',
    kicked,
  });
}

/* ========================== 邮箱：添加 / 更改 ========================== */

/** 邮箱验证码有效期（秒） */
const EMAILCODE_TTL = 10 * 60;

/** 邮箱相关操作的通用前置校验 */
async function emailGuard(env, request) {
  const session = await getSession(env, request);
  if (!session) return { error: json({ ok: false, message: '请先登录', needLogin: true }, 401) };
  const user = await sessionUser(env, session);
  if (!user) return { error: json({ ok: false, message: '账户不存在' }, 404) };
  if (banState(user, Date.now()).banned) {
    return { error: json({ ok: false, message: '该账户已被封禁' }, 403) };
  }
  return { session, user };
}

/** 这个邮箱能不能被该账户使用 */
async function emailAvailable(env, email, user) {
  if (await isEmailRetired(env, email)) {
    return { ok: false, message: '该邮箱已注销，不可使用' };
  }
  const owner = await env.USERS.get('email:' + email);
  if (owner && owner !== user.username) {
    return { ok: false, message: '该邮箱已被其他账户使用' };
  }
  if (user.email && user.email === email) {
    return { ok: false, message: '新邮箱与当前邮箱相同' };
  }
  return { ok: true };
}

/**
 * 邮箱操作第一步：发验证码。
 *
 *   action=add,    step=new —— 账户还没有邮箱时「添加邮箱」：
 *                              要**新邮箱 + 密码**，验证通过即激活账户。
 *   action=change, step=old —— 已有邮箱时「更改邮箱」：先验证**旧邮箱**。
 *   action=change, step=new —— 旧邮箱验证通过后，再验证**新邮箱**。
 */
async function handleEmailRequest(env, request) {
  const g = await emailGuard(env, request);
  if (g.error) return g.error;
  const { user } = g;

  const body = await readJson(request);
  const action = String(body.action || '');
  const step = String(body.step || '');


  let rec = null;
  let to = '';

  if (action === 'add') {
    if (user.email) return json({ ok: false, message: '该账户已有邮箱，请使用「更改邮箱」' }, 400);
    if (step !== 'new') return json({ ok: false, message: '参数不正确' }, 400);

    const pw = String(body.password || '');
    if (!pw) return json({ ok: false, message: '请输入密码' }, 400);
    const hash = await hashPassword(pw, user.salt);
    if (!timingSafeEqual(hash, user.hash)) {
      return json({ ok: false, message: '密码不正确' }, 401);
    }

    const v = validateEmail(body.email);
    if (!v.ok) return json({ ok: false, message: v.message }, 400);
    const av = await emailAvailable(env, v.email, user);
    if (!av.ok) return json({ ok: false, message: av.message }, 400);

    rec = { action: 'add', stage: 'new', newEmail: v.email };
    to = v.email;
  } else if (action === 'change') {
    if (!user.email) return json({ ok: false, message: '该账户还没有邮箱，请使用「添加邮箱」' }, 400);

    if (step === 'old') {
      rec = { action: 'change', stage: 'old' };
      to = user.email;
    } else if (step === 'new') {
      const prev = await env.USERS.get('emailcode:' + user.username, 'json');
      if (!prev || prev.action !== 'change' || !prev.oldVerified) {
        return json({ ok: false, message: '请先验证当前邮箱' }, 400);
      }
      const v = validateEmail(body.email);
      if (!v.ok) return json({ ok: false, message: v.message }, 400);
      const av = await emailAvailable(env, v.email, user);
      if (!av.ok) return json({ ok: false, message: av.message }, 400);

      rec = { action: 'change', stage: 'new', oldVerified: true, newEmail: v.email };
      to = v.email;
    } else {
      return json({ ok: false, message: '参数不正确' }, 400);
    }
  } else {
    return json({ ok: false, message: '不支持的邮箱操作' }, 400);
  }

  // 限流放在各项校验之后：这样「还没验证旧邮箱」之类的真实原因才不会被 429 掩盖
  const ck = 'emailcooldown:' + user.username;
  if (await env.USERS.get(ck)) {
    return json({ ok: false, message: '验证码刚发过，请稍后再试或查看邮箱' }, 429);
  }

  const code = String(Math.floor(100000 + Math.random() * 900000));
  rec.code = code;
  rec.tries = 0;
  await env.USERS.put('emailcode:' + user.username, JSON.stringify(rec), { expirationTtl: EMAILCODE_TTL });
  await env.USERS.put(ck, '1', { expirationTtl: CODE_COOLDOWN });

  const isOld = rec.stage === 'old';
  const title = isOld ? '验证当前邮箱' : action === 'add' ? '添加邮箱' : '验证新邮箱';
  const tip = isOld
    ? '有人正在为你的账户更换绑定邮箱。'
    : action === 'add'
      ? '把这个邮箱绑定到你的账户后，账户即完成激活。'
      : '这是要绑定的新邮箱。';

  const sent = await sendMail(
    env,
    to,
    '【zrfeng.top】' + title + '确认',
    '<div style="font-family:system-ui,-apple-system,\'PingFang SC\',\'Microsoft YaHei\',sans-serif;padding:24px;background:#050807;color:#e8f5ee">' +
      '<h2 style="color:#00ff8c;margin:0 0 12px">' + title + '确认</h2>' +
      '<p style="color:#a9c6b8;margin:0 0 8px">账户 <b style="color:#00ff8c">' + user.username + '</b></p>' +
      '<p style="color:#a9c6b8;margin:0 0 16px">' + tip + '</p>' +
      '<p style="color:#a9c6b8;margin:0 0 8px">确认码：</p>' +
      '<p style="font-size:30px;letter-spacing:8px;font-weight:700;color:#00ff8c;margin:0 0 18px">' + code + '</p>' +
      '<p style="color:#7fa893;font-size:13px;margin:0">10 分钟内有效。</p>' +
      '<p style="color:#5c7a6b;font-size:12px;margin:16px 0 0">如果不是你本人操作，请忽略本邮件，邮箱不会有任何变化。</p>' +
      '</div>'
  );
  if (!sent.ok) return json({ ok: false, message: sent.message }, 502);

  return json({
    ok: true,
    message: '确认码已发送到 ' + maskEmail(to),
    needCode: true,
    action,
    step: rec.stage,
  });
}

/**
 * 邮箱操作第二步：校验验证码。
 * 「更改邮箱」会先用旧邮箱的码走到 ready，再让前端去要新邮箱。
 */
async function handleEmailConfirm(env, request) {
  const g = await emailGuard(env, request);
  if (g.error) return g.error;
  const { user } = g;

  const body = await readJson(request);
  const action = String(body.action || '');
  const code = String(body.code || '').trim();
  if (action !== 'add' && action !== 'change') {
    return json({ ok: false, message: '不支持的邮箱操作' }, 400);
  }
  if (!/^\d{6}$/.test(code)) return json({ ok: false, message: '请输入 6 位验证码' }, 400);

  const key = 'emailcode:' + user.username;
  const rec = await env.USERS.get(key, 'json');
  if (!rec || rec.action !== action) {
    return json({ ok: false, message: '验证码已过期，请重新获取' }, 400);
  }
  if (rec.tries >= 5) {
    await env.USERS.delete(key);
    return json({ ok: false, message: '尝试次数过多，请重新获取验证码' }, 400);
  }
  if (String(code) !== String(rec.code)) {
    rec.tries = (rec.tries || 0) + 1;
    await env.USERS.put(key, JSON.stringify(rec), { expirationTtl: EMAILCODE_TTL });
    return json({ ok: false, message: '验证码不正确' }, 400);
  }

  // 旧邮箱验证通过 → 进入「输入新邮箱」阶段
  if (rec.stage === 'old') {
    rec.stage = 'ready';
    rec.oldVerified = true;
    delete rec.code;
    await env.USERS.put(key, JSON.stringify(rec), { expirationTtl: EMAILCODE_TTL });
    // 清掉冷却，让用户能立刻给新邮箱发码
    await env.USERS.delete('emailcooldown:' + user.username);
    return json({
      ok: true,
      needNewEmail: true,
      message: '当前邮箱已验证，请输入新的邮箱地址',
    });
  }

  // 正式生效
  const newEmail = rec.newEmail;
  const av = await emailAvailable(env, newEmail, user);
  if (!av.ok) return json({ ok: false, message: av.message }, 409);

  const oldEmail = user.email;
  if (oldEmail && oldEmail !== newEmail) await env.USERS.delete('email:' + oldEmail);

  user.email = newEmail;
  user.verified = true; // 邮箱验证通过 = 账户已激活
  user.emailChangedAt = Date.now();
  await putUser(env, user);
  await env.USERS.delete(key);
  await env.USERS.delete('emailcooldown:' + user.username);

  const wasAdd = rec.action === 'add';
  return json({
    ok: true,
    message: wasAdd ? '邮箱已添加，账户已激活' : '邮箱已更新',
    email: newEmail,
    account: accountStatus(user),
  });
}

/* ========================== 邮箱：删除现有邮箱 ========================== */

/**
 * 删除已绑定的邮箱。
 *
 * 为什么要有这个功能：有人换邮箱号，旧邮箱可能已经不再属于他；
 * 留着绑定会让「用邮箱找回密码」这条路指向一个他收不到的地方。
 *
 * 流程和「更改邮箱」一样是两步，但方向相反：
 *   1. 向**当前绑定的邮箱**发验证码 —— 证明操作者确实能收到这个邮箱的邮件；
 *   2. 输入验证码确认，才真正解绑。
 *
 * 注意：删掉邮箱后账户会退回「未激活」状态（因为激活＝完成邮箱验证），
 * 试用账户则回到试用倒计时。这是刻意的 —— 没有邮箱就无法验证，不能算已激活。
 */

/** 请求删除：发验证码到当前邮箱 */
async function handleEmailDeleteRequest(env, request) {
  const g = await emailGuard(env, request);
  if (g.error) return g.error;
  const { user } = g;

  if (!user.email) {
    return json({ ok: false, message: '该账户没有绑定邮箱，无需删除' }, 400);
  }
  if (user.isTrial) {
    return json({ ok: false, message: '试用账户不能删除邮箱' }, 400);
  }

  // 账户锁定中不给发码（避免有人一边被锁一边继续试）
  const lock = await getLock(env, user.username);
  if (lock) {
    return json({ ok: false, message: lockedMessage(lock), locked: true, until: lock.until }, 429);
  }

  // 限流：和其他邮箱操作共用冷却键
  const ck = 'emailcooldown:' + user.username;
  if (await env.USERS.get(ck)) {
    return json({ ok: false, message: '验证码刚发过，请稍后再试或查看邮箱' }, 429);
  }

  const code = String(Math.floor(100000 + Math.random() * 900000));
  const rec = { action: 'delete', stage: 'confirm', code, tries: 0 };
  await env.USERS.put('emailcode:' + user.username, JSON.stringify(rec), { expirationTtl: EMAILCODE_TTL });
  await env.USERS.put(ck, '1', { expirationTtl: CODE_COOLDOWN });

  const sent = await sendMail(
    env,
    user.email,
    '【zrfeng.top】删除邮箱确认',
    '<div style="font-family:system-ui,-apple-system,\'PingFang SC\',\'Microsoft YaHei\',sans-serif;padding:24px;background:#050807;color:#e8f5ee">' +
      '<h2 style="color:#00ff8c;margin:0 0 12px">删除邮箱确认</h2>' +
      '<p style="color:#a9c6b8;margin:0 0 8px">账户 <b style="color:#00ff8c">' + user.username + '</b></p>' +
      '<p style="color:#a9c6b8;margin:0 0 16px">有人正在为你的账户<b>删除绑定邮箱</b>。</p>' +
      '<p style="color:#a9c6b8;margin:0 0 8px">确认码：</p>' +
      '<p style="font-size:30px;letter-spacing:8px;font-weight:700;color:#00ff8c;margin:0 0 18px">' + code + '</p>' +
      '<p style="color:#7fa893;font-size:13px;margin:0">10 分钟内有效。</p>' +
      '<p style="color:#5c7a6b;font-size:12px;margin:16px 0 0">如果不是你本人操作，请忽略本邮件，邮箱不会有任何变化。</p>' +
      '</div>'
  );
  if (!sent.ok) return json({ ok: false, message: sent.message }, 502);

  return json({
    ok: true,
    message: '确认码已发送到 ' + maskEmail(user.email),
    needCode: true,
    email: maskEmail(user.email),
  });
}

/** 确认删除：校验验证码后解绑邮箱 */
async function handleEmailDeleteConfirm(env, request) {
  const g = await emailGuard(env, request);
  if (g.error) return g.error;
  const { user } = g;

  const code = String((await readJson(request)).code || '').trim();
  if (!/^\d{6}$/.test(code)) return json({ ok: false, message: '请输入 6 位验证码' }, 400);

  if (!user.email) return json({ ok: false, message: '该账户没有绑定邮箱' }, 400);

  const key = 'emailcode:' + user.username;
  const rec = await env.USERS.get(key, 'json');
  if (!rec || rec.action !== 'delete') {
    return json({ ok: false, message: '验证码已过期，请重新获取' }, 400);
  }
  if (rec.tries >= 5) {
    await env.USERS.delete(key);
    return json({ ok: false, message: '尝试次数过多，请重新获取验证码' }, 400);
  }
  if (String(code) !== String(rec.code)) {
    rec.tries = (rec.tries || 0) + 1;
    await env.USERS.put(key, JSON.stringify(rec), { expirationTtl: EMAILCODE_TTL });
    return json({ ok: false, message: '验证码不正确' }, 400);
  }

  // 真正解绑
  const oldEmail = user.email;
  await env.USERS.delete('email:' + oldEmail);

  user.email = '';
  user.verified = false;   // 激活＝完成邮箱验证；没有邮箱就不算激活
  user.emailDeletedAt = Date.now();
  await putUser(env, user);
  await env.USERS.delete(key);
  await env.USERS.delete('emailcooldown:' + user.username);

  return json({
    ok: true,
    message: '邮箱已删除，账户已回到未激活状态',
    email: '',
    account: accountStatus(user),
  });
}

/* ========================== 维护期间：工作人员预览 ========================== */

/** 从 Cookie 里取维护通行证 */
function maintPassOf(request) {
  const m = (request.headers.get('Cookie') || '').match(/(?:^|;\s*)maintpass=([a-f0-9]{32})/);
  return m ? m[1] : null;
}

/**
 * 这次请求是否持有有效的维护通行证。
 * 只在维护进行中有效，且必须在 KV 里对得上 —— 维护一结束整条配置就被删了，
 * 通行证自然失效。
 */
async function maintUnlocked(env, request, m) {
  if (!m || !m.key) return false;
  const token = maintPassOf(request);
  if (!token) return false;
  try {
    const rec = await env.USERS.get('maintpass:' + token, 'json');
    return !!(rec && rec.until && Date.now() < rec.until);
  } catch {
    return false;
  }
}

/**
 * 工作人员用「本次维护访问密钥」换取通行证。
 * 密钥由管理员在控制台随时自定义，维护结束自动销毁。
 */
async function handleMaintUnlock(env, request) {
  const now = Date.now();
  const m = await getMaintenance(env);
  if (!m || !(now >= m.start && now < m.end)) {
    return json({ ok: false, message: '当前不在维护时段' }, 400);
  }
  if (!m.key) return json({ ok: false, message: '本次维护没有设置访问密钥' }, 400);

  const body = await readJson(request);
  const input = String(body.key || '').trim();
  if (!input) return json({ ok: false, message: '请输入访问密钥' }, 400);
  if (!timingSafeEqual(input, String(m.key))) {
    return json({ ok: false, message: '密钥不正确' }, 403);
  }

  const token = randomHex(16);
  const ttl = Math.max(60, Math.ceil((m.end - now) / 1000));
  await env.USERS.put('maintpass:' + token, JSON.stringify({ until: m.end, at: now }), {
    expirationTtl: ttl,
  });

  const headers = new Headers({ 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' });
  headers.append(
    'Set-Cookie',
    `maintpass=${token}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${ttl}`
  );
  return new Response(JSON.stringify({ ok: true, message: '已进入预览模式' }), { status: 200, headers });
}

/* ========================== 找回密码 ========================== */

/** 新密码的基本校验 */
function checkNewPassword(pw) {
  if (!pw || pw.length < 6) return '密码至少 6 位';
  if (pw.length > 128) return '密码过长';
  return null;
}

/**
 * 方式一：用「恢复代码」重设密码。
 * 恢复代码形如 key--用户名:邮箱:密码--32位随机；代码里带着旧密码，
 * 所以这里直接拿它去核对哈希即可 —— 代码本身不需要在服务端存一份。
 */
async function handleRecoverByCode(env, request) {
  const body = await readJson(request);
  const code = String(body.code || '').trim();
  const newPassword = String(body.password || '');

  const bad = checkNewPassword(newPassword);
  if (bad) return json({ ok: false, message: bad }, 400);
  if (!code) return json({ ok: false, message: '请输入恢复代码' }, 400);

  const parsed = parseRecoveryCode(code);
  if (!parsed) return json({ ok: false, message: '恢复代码格式不正确' }, 400);

  // 代码里没有明文用户名，只能拿哈希去反查账户。
  // 反查用到的是同一个哈希函数，找不到就说明代码不对。
  const user = await findUserByRecoveryTag(env, parsed.userTag);
  if (!user) return json({ ok: false, message: '恢复代码不正确' }, 401);
  if (!(await verifyRecoveryCode(user, parsed))) {
    return json({ ok: false, message: '恢复代码不正确' }, 401);
  }

  const kicked = await applyNewPassword(env, user, newPassword);
  return json({
    ok: true,
    message: '密码已重设，请用新密码登录',
    username: user.username,
    kicked,
  });
}

/**
 * 方式二：用绑定邮箱收验证码重设密码。
 * 账户要存在且绑定了邮箱；为了不泄露「某个账号是否存在」，
 * 找不到时也回同样的提示。
 */
async function handleRecoverByEmailRequest(env, request, ip) {
  const body = await readJson(request);
  const human = await checkHuman(env, body, ip);
  if (!human.ok) return json({ ok: false, message: human.message }, 400);

  const account = String(body.account || '').trim().toLowerCase();
  if (!account) return json({ ok: false, message: '请输入用户名或邮箱' }, 400);

  const generic = { ok: true, message: '如果该账户存在且绑定了邮箱，验证码已发送，请查收' };
  const user = await findByLogin(env, account);
  if (!user || !user.email) return json(generic);

  const ck = 'recovercooldown:' + user.username;
  if (await env.USERS.get(ck)) {
    return json({ ok: false, message: '验证码刚发过，请稍后再试' }, 429);
  }

  const code = String(Math.floor(100000 + Math.random() * 900000));
  await env.USERS.put(
    'recovercode:' + user.username,
    JSON.stringify({ code, tries: 0, at: Date.now() }),
    { expirationTtl: RECOVER_TTL }
  );
  await env.USERS.put(ck, '1', { expirationTtl: CODE_COOLDOWN });

  const sent = await sendMail(
    env,
    user.email,
    '【zrfeng.top】重设密码验证',
    '<div style="font-family:system-ui,-apple-system,\'PingFang SC\',\'Microsoft YaHei\',sans-serif;padding:24px;background:#050807;color:#e8f5ee">' +
      '<h2 style="color:#00ff8c;margin:0 0 12px">重设密码验证</h2>' +
      '<p style="color:#a9c6b8;margin:0 0 8px">账户 <b style="color:#00ff8c">' + user.username + '</b> 正在申请重设密码。</p>' +
      '<p style="color:#a9c6b8;margin:0 0 8px">验证码：</p>' +
      '<p style="font-size:30px;letter-spacing:8px;font-weight:700;color:#00ff8c;margin:0 0 18px">' + code + '</p>' +
      '<p style="color:#7fa893;font-size:13px;margin:0">10 分钟内有效。</p>' +
      '<p style="color:#5c7a6b;font-size:12px;margin:16px 0 0">如果这不是你本人操作，请忽略本邮件，密码不会有任何变化。</p>' +
      '</div>'
  );
  if (!sent.ok) return json({ ok: false, message: sent.message }, 502);
  return json(generic);
}

/** 方式二第二步：验证码 + 新密码 */
async function handleRecoverByEmailConfirm(env, request) {
  const body = await readJson(request);
  const account = String(body.account || '').trim().toLowerCase();
  const code = String(body.code || '').trim();
  const newPassword = String(body.password || '');

  const bad = checkNewPassword(newPassword);
  if (bad) return json({ ok: false, message: bad }, 400);
  if (!/^\d{6}$/.test(code)) return json({ ok: false, message: '请输入 6 位验证码' }, 400);

  const user = await findByLogin(env, account);
  if (!user) return json({ ok: false, message: '验证码已过期，请重新获取' }, 400);

  const key = 'recovercode:' + user.username;
  const rec = await env.USERS.get(key, 'json');
  if (!rec) return json({ ok: false, message: '验证码已过期，请重新获取' }, 400);
  if (rec.tries >= 5) {
    await env.USERS.delete(key);
    return json({ ok: false, message: '尝试次数过多，请重新获取' }, 400);
  }
  if (!timingSafeEqual(code, String(rec.code))) {
    rec.tries = (rec.tries || 0) + 1;
    await env.USERS.put(key, JSON.stringify(rec), { expirationTtl: RECOVER_TTL });
    return json({ ok: false, message: '验证码不正确' }, 401);
  }

  await env.USERS.delete(key);
  await env.USERS.delete('recovercooldown:' + user.username);
  const kicked = await applyNewPassword(env, user, newPassword);
  return json({ ok: true, message: '密码已重设，请用新密码登录', username: user.username, kicked });
}

/* ========================== 新设备登录验证 ========================== */

/**
 * 「管理员给的密钥」表：{ "账户名": "密钥" }。
 * 存在 Cloudflare 密钥 DEVICE_KEYS 里，代码里一个字都不留。
 * 用于**没有邮箱**的账户（收不到验证码）在新设备上确认身份。
 */
function deviceKeys(env) {
  try {
    const j = JSON.parse(env.DEVICE_KEYS || '{}');
    return j && typeof j === 'object' ? j : {};
  } catch {
    return {};
  }
}

/** 从 Cookie 里取设备标记 */
function deviceIdOf(request) {
  const m = (request.headers.get('Cookie') || '').match(/(?:^|;\s*)device=([a-f0-9]{32})/);
  return m ? m[1] : null;
}

/** 生成设备标记 Cookie */
function deviceCookie(id) {
  return `device=${id}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${DEVICE_COOKIE_TTL}`;
}

/** 这个设备之前在该账户上登录成功过吗 */
async function isKnownDevice(env, user, deviceId) {
  if (!deviceId) return false;
  let list = [];
  try {
    list = (await env.USERS.get('devices:' + user.username, 'json')) || [];
  } catch {
    list = [];
  }
  return Array.isArray(list) && list.includes(deviceId);
}

/** 记住一台设备（最近使用的排前面） */
async function rememberDevice(env, username, deviceId) {
  if (!deviceId) return;
  let list = [];
  try {
    list = (await env.USERS.get('devices:' + username, 'json')) || [];
  } catch {
    list = [];
  }
  if (!Array.isArray(list)) list = [];
  const next = [deviceId, ...list.filter((x) => x !== deviceId)].slice(0, MAX_DEVICES);
  await env.USERS.put('devices:' + username, JSON.stringify(next));
}

/** 发一封「新设备登录」验证码邮件 */
async function sendDeviceCode(env, user, code) {
  return await sendMail(
    env,
    user.email,
    '【zrfeng.top】新设备登录验证',
    '<div style="font-family:system-ui,-apple-system,\'PingFang SC\',\'Microsoft YaHei\',sans-serif;padding:24px;background:#050807;color:#e8f5ee">' +
      '<h2 style="color:#00ff8c;margin:0 0 12px">新设备登录验证</h2>' +
      '<p style="color:#a9c6b8;margin:0 0 8px">账户 <b style="color:#00ff8c">' + user.username + '</b> 正在一台<b>没有登录过</b>的设备上登录。</p>' +
      '<p style="color:#a9c6b8;margin:0 0 16px">如果这是你本人，请输入下面的验证码完成登录；如果不是，请忽略本邮件并尽快修改密码。</p>' +
      '<p style="font-size:30px;letter-spacing:8px;font-weight:700;color:#00ff8c;margin:0 0 18px">' + code + '</p>' +
      '<p style="color:#7fa893;font-size:13px;margin:0">10 分钟内有效。</p>' +
      '</div>'
  );
}

/**
 * 新设备登录第二步：凭票据 + 邮件验证码换取会话。
 * 通过后把这台设备记进账户的已知设备列表，以后同一台设备就不用再验证。
 */
async function handleDeviceVerify(env, request) {
  const body = await readJson(request);
  const ticket = String(body.ticket || '').trim();
  if (!/^[a-f0-9]{32}$/.test(ticket)) {
    return json({ ok: false, message: '登录票据无效，请重新登录' }, 400);
  }

  const key = 'devlogin:' + ticket;
  const rec = await env.USERS.get(key, 'json');
  if (!rec) return json({ ok: false, message: '验证已过期，请重新登录' }, 400);

  const user = await getUser(env, rec.username);
  if (!user) return json({ ok: false, message: '账户不存在' }, 404);

  // 账户被锁 → 直接拦下（已登录设备不受影响）
  const lock = await getLock(env, rec.username);
  if (lock) {
    await env.USERS.delete(key);
    return json({ ok: false, message: lockedMessage(lock), locked: true, until: lock.until }, 429);
  }

  // 重发验证码
  if (body.resend) {
    if (await env.USERS.get('devcooldown:' + ticket)) {
      return json({ ok: false, message: '验证码刚发过，请稍后再试' }, 429);
    }
    const code = String(Math.floor(100000 + Math.random() * 900000));
    rec.code = code;
    rec.tries = 0;
    await env.USERS.put(key, JSON.stringify(rec), { expirationTtl: DEVLOGIN_TTL });
    await env.USERS.put('devcooldown:' + ticket, '1', { expirationTtl: CODE_COOLDOWN });
    const sent = await sendDeviceCode(env, user, code);
    if (!sent.ok) return json({ ok: false, message: sent.message }, 502);
    return json({ ok: true, message: '验证码已重新发送到 ' + maskEmail(user.email) });
  }

  if (rec.tries >= 5) {
    await env.USERS.delete(key);
    return json({ ok: false, message: '尝试次数过多，请重新登录' }, 400);
  }

  // 无邮箱账户：核对「管理员给的密钥」
  if (rec.mode === 'key') {
    const input = String(body.key || body.code || '').trim();
    if (!input) return json({ ok: false, message: '请输入密钥' }, 400);
    const expected = String(deviceKeys(env)[rec.username] || '');
    const pass = expected && timingSafeEqual(input, expected);
    if (!pass) {
      rec.tries = (rec.tries || 0) + 1;
      await env.USERS.put(key, JSON.stringify(rec), { expirationTtl: DEVLOGIN_TTL });
      return json({ ok: false, message: '你无权访问' }, 403);
    }
  } else {
    const code = String(body.code || '').trim();
    if (!/^\d{6}$/.test(code)) return json({ ok: false, message: '请输入 6 位验证码' }, 400);
    if (!timingSafeEqual(code, String(rec.code || ''))) {
      rec.tries = (rec.tries || 0) + 1;
      // 2FA 验证码错 5 次 → 锁账户 10 分钟
      const f = await recordFailure(env, rec.username, 'twofa', TWOFA_FAIL_MAX);
      if (f.locked) {
        await env.USERS.delete(key);
        await env.USERS.delete('devcooldown:' + ticket);
        return json(
          { ok: false, message: lockedMessage({ until: f.until }), locked: true, until: f.until },
          429
        );
      }
      await env.USERS.put(key, JSON.stringify(rec), { expirationTtl: DEVLOGIN_TTL });
      return json(
        { ok: false, message: '验证码不正确', triesLeft: Math.max(0, TWOFA_FAIL_MAX - f.tries) },
        401
      );
    }
  }

  // 通过：记住设备 + 建会话（失败计数清零）
  await clearFailures(env, rec.username, 'twofa');
  await rememberDevice(env, user.username, rec.deviceId);
  await env.USERS.delete(key);
  await env.USERS.delete('devcooldown:' + ticket);

  const status = accountStatus(user);
  const { cookie } = await createSession(env, user);
  // 两个 Cookie 必须用 Headers.append 分开发 —— 用数组会被拼成一条，device 标记就丢了
  const headers = new Headers({
    'content-type': 'application/json; charset=utf-8',
    'cache-control': 'no-store',
  });
  headers.append('Set-Cookie', cookie);
  headers.append('Set-Cookie', deviceCookie(rec.deviceId));
  // 和 /api/login 一致：按账户地区决定登录后进哪个语种站
  const site = await siteForUser(env, user, request);
  if (site.lang) headers.append('Set-Cookie', langCookieHeader(site.lang));
  return new Response(
    JSON.stringify({
      ok: true,
      message: '验证通过，登录成功',
      user: {
        username: user.username,
        email: user.email,
        isAdmin: isAdminRole(roleOf(user)),
        role: roleOf(user),
        isSuper: roleOf(user) === 'super',
        region: site.region,
      },
      site: site.path,
      account: status,
    }),
    { status: 200, headers }
  );
}

/* ========================== 中英文分站 ========================== */

/**
 * 语种偏好 Cookie。只有用户在页面上点了「中文 / English」、或在中英选择页
 * 选了语种才会写。它不再和 IP 挂钩 —— 站点不再按 IP 猜语种。
 */
const LANG_COOKIE = 'zrfeng-lang';
const LANG_COOKIE_MAX_AGE = 60 * 60 * 24 * 180; // 半年

/**
 * 地区准入开关。
 *   true  → 非中国大陆 / 美国 IP 返回「暂未开通」提示页（regionPageHtml）
 *   false → 不拦截，全球都能访问；提示页代码保留，随时改回 true 就能启用
 *
 * 注意：这个开关只管「能不能进站」，不管「进中文站还是英文站」——
 * 后者由账户里选的地区 / 本机选的语种决定，见 resolveSiteLang。
 */
const REGION_GATE_ENABLED = false;

/**
 * 中文站聊天室开关。
 *   false → /zh_cn/chat 下架，访问返回「地域限制」提示页（英文站不受影响）
 *   true  → 恢复上线
 *
 * 只是关掉中文站这一个入口：/en_us/chat 一直在，相关 API（/api/chat*）
 * 也不动 —— 英文站还要用，而且服务端身份只认 session，不认语种。
 */
const ZH_CHAT_ENABLED = false;

/** 控制台「所在地区」里可选的地区 → 语种。加新地区只改这一张表 */
/* 站点语种地区表 —— 加地区只改这里。
 *
 * id     ISO 3166-1 alpha-2 国家码，存进账户偏好和前端下拉框的 value
 * name   中文名（中文控制台、中文选择页用）
 * nameEn 英文名（英文控制台用）
 * lang   选了这个地区进哪个语种站：'zh' → /zh_cn/，'en' → /en_us/
 *
 * 前端不硬编码这张表：控制台「所在地区」下拉框由 /api/me 的 regions 渲染，
 * 并按 lang 自动分组。所以以后加国家 = 在这里加一行，不用动任何 HTML。
 */
const SITE_REGIONS = [
  { id: 'CN', name: '中国大陆', nameEn: 'Mainland China', lang: 'zh' },
  { id: 'HK', name: '中国香港', nameEn: 'Hong Kong SAR, China', lang: 'zh_hant' },
  { id: 'MO', name: '中国澳门', nameEn: 'Macao SAR, China', lang: 'zh_hant' },
  { id: 'TW', name: '中国台湾', nameEn: 'Taiwan, China', lang: 'zh_hant' },
  { id: 'US', name: '美国', nameEn: 'United States', lang: 'en' },
  // 其他国家 / 地区统一走英文站，不逐个列出来
  { id: 'OTHER', name: '其他国籍 / 地区', nameEn: 'Other country / region', lang: 'en' },
];

/** 站点语种标识：zh（简体）/ zh_hant（繁体）/ en（英文） */
const SITE_LANGS = ['zh', 'zh_hant', 'en'];

/** 语种 → 站点目录 */
const LANG_SITE = {
  zh: '/zh_cn/',
  zh_hant: '/zh_tw/',
  en: '/en_us/',
};

/** 站点目录前缀 → 语种 */
const SITE_PREFIX_LANG = [
  ['/zh_tw', 'zh_hant'],
  ['/zh_cn', 'zh'],
  ['/en_us', 'en'],
];

/** 简介：地区代码 → 语种；不认识的地区返回 null（当作「还没选」） */
function langOfRegion(region) {
  const r = String(region || '').toUpperCase();
  const hit = SITE_REGIONS.filter((x) => x.id === r)[0];
  return hit ? hit.lang : null;
}

/** 按路径前缀判断在哪个语种站；不在任何语种目录里返回 null */
function langOfPath(path) {
  for (const [prefix, lang] of SITE_PREFIX_LANG) {
    if (path === prefix || path.indexOf(prefix + '/') === 0) return lang;
  }
  return null;
}

/** 某个语种的页面路径 → 换成另一个语种的同路径（找不到就回该语种首页） */
function swapSitePath(path, toLang) {
  const from = langOfPath(path);
  const base = LANG_SITE[toLang] || LANG_SITE.en;
  if (!from) return base;
  const rest = path.slice(LANG_SITE[from].length - 1); // 保留开头的 /
  return base.replace(/\/$/, '') + (rest === '/' ? '/' : rest);
}

/** 读单个 Cookie（不引第三方库，写死这里够用） */
function readCookie(header, name) {
  if (!header) return null;
  for (const part of String(header).split(';')) {
    const i = part.indexOf('=');
    if (i < 0) continue;
    if (part.slice(0, i).trim() !== name) continue;
    try {
      return decodeURIComponent(part.slice(i + 1).trim());
    } catch {
      return part.slice(i + 1).trim();
    }
  }
  return null;
}

/** 只有「页面」才参与地区跳转，静态资源（js/css/图片/字体…）一律不碰 */
/** 只有「页面」才参与地区跳转，静态资源（js/css/图片/字体/文档…）一律不碰 */
function isPagePath(path) {
  if (/\/(LICENSE|LICENCE|COPYING|NOTICE|README)(\.[a-z0-9]+)?$/i.test(path)) return false;
  return !/\.(js|css|json|txt|xml|map|png|jpe?g|gif|svg|webp|avif|ico|bmp|woff2?|ttf|otf|eot|mp4|webm|mp3|pdf|zip|gz|docx?|xlsx?|pptx?|csv|epub|mobi)$/i.test(path);
}

/** 302 跳转，带 no-store 免得 CDN 把某个地区的结果缓存给所有人 */
function redirectTo(location, cookieValue, status) {
  const headers = { location, 'cache-control': 'no-store' };
  if (cookieValue) {
    headers['set-cookie'] =
      LANG_COOKIE + '=' + cookieValue + '; Path=/; Max-Age=' + LANG_COOKIE_MAX_AGE + '; SameSite=Lax';
  }
  return new Response(null, { status: status || 302, headers });
}

/** Cookie 里记的语种（zh / zh_hant / en）；没选过返回 null */
function pickLang(request) {
  const cookie = readCookie(request.headers.get('Cookie'), LANG_COOKIE);
  if (SITE_LANGS.indexOf(cookie) >= 0) return cookie;
  return null;
}

/**
 * 这台机器该进中文站还是英文站。**完全不看 IP**。
 *
 *   1) 已登录且在控制台选过「所在地区」→ 用地区对应的语种（跨设备生效）
 *   2) 本机选过语种（页面切换链接 / 中英选择页 / 控制台改地区时写下的 Cookie）
 *   3) 都没有 → null，根路径渲染中英选择页，让访客自己点
 *
 * 返回 'zh' / 'en' / null。
 */
async function resolveSiteLang(request, env) {
  if (env && env.USERS) {
    try {
      const s = await getSession(env, request);
      if (s) {
        const pref = await getPref(env, s.username);
        // 账户语言优先于地区：用户手动切过语言，说明那是他当下想看的文字
        const byLang = pref && SITE_LANGS.indexOf(pref.lang) >= 0 ? pref.lang : null;
        if (byLang) return byLang;
        const byRegion = pref ? langOfRegion(pref.region) : null;
        if (byRegion) return byRegion;
      }
    } catch {
      /* 读会话失败就当没登录，继续往下判断 */
    }
  }

  const cookie = pickLang(request);
  if (cookie) return cookie;
  return null;
}

/** 写语种 Cookie 的 Set-Cookie 头（一条字符串，方便 append） */
function langCookieHeader(lang) {
  return LANG_COOKIE + '=' + lang + '; Path=/; Max-Age=' + LANG_COOKIE_MAX_AGE + '; SameSite=Lax';
}

/**
 * 登录成功后该把这个人送去哪个站。优先级：
 *   1) 账户保存的界面语言（用户在右上角切过并选了「保存到账户」）—— 最直接表达意图
 *   2) 账户选的「所在地区 / 国籍」—— 没单独存过语言时按地区推断
 *   3) 本机语种 Cookie —— 这台设备上次选的
 *   4) 都没有 → 英文（全球通用语言）
 */
async function siteForUser(env, user, request) {
  let region = null;
  let prefLang = null;
  try {
    const pref = await getPref(env, user && user.username);
    if (pref && SITE_LANGS.indexOf(pref.lang) >= 0) prefLang = pref.lang;
    region = pref && langOfRegion(pref.region) ? String(pref.region).toUpperCase() : null;
  } catch {
    region = null;
  }
  const lang = prefLang || langOfRegion(region) || pickLang(request) || 'en';
  return {
    region,
    lang,
    path: LANG_SITE[lang] || LANG_SITE.en,
  };
}

/**
 * ?lang=zh / ?lang=en：记住选择，然后跳到去掉该参数的原路径。
 * 中英文页面上的切换链接都指向这里。
 */
function handleLangSwitch(request, url) {
  const want = (url.searchParams.get('lang') || '').toLowerCase();
  if (SITE_LANGS.indexOf(want) < 0) return null;
  const clean = new URL(url.toString());
  clean.searchParams.delete('lang');

  // 页面上切换链接本来就写好了目标目录；这里再兜一层，
  // 手输 /zh_cn/notice/?lang=en 时也能直接落到 /en_us/notice/。
  const p = clean.pathname;
  if (langOfPath(p) && langOfPath(p) !== want) {
    clean.pathname = swapSitePath(p, want);
  }

  return redirectTo(clean.toString(), want);
}

/**
 * 地区跳转：美国 IP 默认进英文站（/en_us/ + 原路径）。
 * 不跳的情况：已经在 /en_us/、用户手动选过中文、非页面请求。
 */
/* ---------------------- 地区准入 ---------------------- */

/**
 * 严格白名单：只对中国大陆和美国开放。
 *   CN → /zh_cn/…   US → /en_us/…   其他地区 → 「暂未开通」提示页（按当地语言）
 *
 * 页面上没有任何「继续访问」入口 —— 想绕过（自己出差/挂梯子调试时）只能在地址后面
 * 手动加 ?region=allow，它写的是**会话级** Cookie（关掉浏览器即失效），
 * 和老版本那个 180 天的 zrfeng-region=allow 完全不是一回事。
 */

/** 国家/地区 → 提示页语言。表里没有的一律英文 */
const REGION_LANG_BY_COUNTRY = {
  // CN / US 不会被拦，这里只是让 /api/region 自检时能报出对应语言
  CN: 'zh-Hans', US: 'en',
  JP: 'ja', KR: 'ko',
  TW: 'zh-Hant', HK: 'zh-Hant', MO: 'zh-Hant',
  DE: 'de', AT: 'de', CH: 'de', LI: 'de',
  FR: 'fr', BE: 'fr', LU: 'fr', MC: 'fr',
  ES: 'es', MX: 'es', AR: 'es', CO: 'es', CL: 'es', PE: 'es', VE: 'es', UY: 'es',
  EC: 'es', BO: 'es', PY: 'es', CR: 'es', PA: 'es', DO: 'es', GT: 'es', HN: 'es',
  SV: 'es', NI: 'es', CU: 'es', PR: 'es',
  PT: 'pt', BR: 'pt', AO: 'pt', MZ: 'pt', CV: 'pt', GW: 'pt', ST: 'pt', TL: 'pt',
  IT: 'it', SM: 'it', VA: 'it',
  RU: 'ru', BY: 'ru', KZ: 'ru', KG: 'ru',
  UA: 'uk',
  NL: 'nl', SR: 'nl',
  PL: 'pl',
  TR: 'tr',
  SA: 'ar', AE: 'ar', EG: 'ar', QA: 'ar', KW: 'ar', BH: 'ar', OM: 'ar', JO: 'ar',
  LB: 'ar', IQ: 'ar', DZ: 'ar', MA: 'ar', TN: 'ar', LY: 'ar', SD: 'ar', YE: 'ar', PS: 'ar',
  VN: 'vi',
  TH: 'th',
  ID: 'id',
  MY: 'ms', BN: 'ms',
  SE: 'sv',
  IN: 'hi',
};

/** 提示页文案。键是语言代码，缺哪个就退回 en。
 *  note / en / zh 是早期「继续访问」入口的文案，入口已移除，留着备用。 */
const REGION_TEXT = {
  en: {
    title: 'Not available in your region',
    h1: "We're not available in your region yet",
    body: 'Sorry — zrfeng.top does not offer service in your region at the moment.',
    note: 'If you think this is a mistake, you can continue anyway:',
    en: 'Continue in English',
    zh: 'Go to the Chinese site',
    contact: 'Questions? Contact us:',
  },
  ja: {
    title: 'お住まいの地域ではご利用いただけません',
    h1: 'お住まいの地域ではまだサービスを提供していません',
    body: '申し訳ありません。zrfeng.top は現在、お住まいの地域ではサービスを提供していません。',
    note: '誤りだと思われる場合は、そのまま続行できます：',
    en: '英語版へ進む',
    zh: '中国語版へ進む',
    contact: 'ご不明な点はこちらまでお問い合わせください：',
  },
  ko: {
    title: '귀하의 지역에서는 이용할 수 없습니다',
    h1: '아직 귀하의 지역에서는 서비스를 제공하지 않습니다',
    body: '죄송합니다. zrfeng.top은 현재 귀하의 지역에서 서비스를 제공하지 않습니다.',
    note: '오류라고 생각되면 계속 진행할 수 있습니다:',
    en: '영어판으로 이동',
    zh: '중국어판으로 이동',
    contact: '문의 사항은 아래로 연락해 주세요:',
  },
  'zh-Hant': {
    title: '您所在地區暫未提供服務',
    h1: '我們尚未在您所在地區提供服務',
    body: '抱歉，zrfeng.top 目前未在您所在地區提供服務。',
    note: '若您認為這是誤判，仍可繼續前往：',
    en: '前往英文站',
    zh: '前往中文站',
    contact: '如有疑問，請聯絡我們：',
  },
  de: {
    title: 'In Ihrer Region nicht verfügbar',
    h1: 'In Ihrer Region sind wir noch nicht verfügbar',
    body: 'Leider bietet zrfeng.top in Ihrer Region derzeit keinen Dienst an.',
    note: 'Wenn Sie glauben, dass dies ein Fehler ist, können Sie trotzdem fortfahren:',
    en: 'Auf Englisch fortfahren',
    zh: 'Zur chinesischen Website',
    contact: 'Fragen? Kontaktieren Sie uns:',
  },
  fr: {
    title: 'Non disponible dans votre région',
    h1: "Nous ne sommes pas encore disponibles dans votre région",
    body: 'Désolé, zrfeng.top ne propose pas encore de service dans votre région.',
    note: "Si vous pensez qu'il s'agit d'une erreur, vous pouvez continuer :",
    en: 'Continuer en anglais',
    zh: 'Aller au site chinois',
    contact: 'Une question ? Contactez-nous :',
  },
  es: {
    title: 'No disponible en tu región',
    h1: 'Todavía no estamos disponibles en tu región',
    body: 'Lo sentimos, zrfeng.top no ofrece servicio en tu región por el momento.',
    note: 'Si crees que es un error, puedes continuar de todos modos:',
    en: 'Continuar en inglés',
    zh: 'Ir al sitio en chino',
    contact: '¿Preguntas? Contáctanos:',
  },
  pt: {
    title: 'Indisponível na sua região',
    h1: 'Ainda não estamos disponíveis na sua região',
    body: 'Desculpe, o zrfeng.top não oferece serviço na sua região no momento.',
    note: 'Se acredita que isto é um erro, pode continuar mesmo assim:',
    en: 'Continuar em inglês',
    zh: 'Ir para o site em chinês',
    contact: 'Dúvidas? Fale conosco:',
  },
  it: {
    title: 'Non disponibile nella tua regione',
    h1: 'Non siamo ancora disponibili nella tua regione',
    body: 'Spiacenti, zrfeng.top non offre il servizio nella tua regione al momento.',
    note: 'Se pensi che sia un errore, puoi continuare comunque:',
    en: 'Continua in inglese',
    zh: 'Vai al sito cinese',
    contact: 'Domande? Contattaci:',
  },
  ru: {
    title: 'Сервис недоступен в вашем регионе',
    h1: 'Мы пока не работаем в вашем регионе',
    body: 'Извините, zrfeng.top не предоставляет услуги в вашем регионе.',
    note: 'Если вы считаете, что это ошибка, можно продолжить:',
    en: 'Продолжить на английском',
    zh: 'Перейти на китайский сайт',
    contact: 'Есть вопросы? Напишите нам:',
  },
  uk: {
    title: 'Сервіс недоступний у вашому регіоні',
    h1: 'Ми поки не працюємо у вашому регіоні',
    body: 'Вибачте, zrfeng.top не надає послуги у вашому регіоні.',
    note: 'Якщо ви вважаєте, що це помилка, можна продовжити:',
    en: 'Продовжити англійською',
    zh: 'Перейти на китайський сайт',
    contact: 'Є питання? Напишіть нам:',
  },
  nl: {
    title: 'Niet beschikbaar in jouw regio',
    h1: 'We zijn nog niet beschikbaar in jouw regio',
    body: 'Sorry, zrfeng.top biedt momenteel geen dienst aan in jouw regio.',
    note: 'Als je denkt dat dit een fout is, kun je toch doorgaan:',
    en: 'Doorgaan in het Engels',
    zh: 'Naar de Chinese site',
    contact: 'Vragen? Neem contact op:',
  },
  pl: {
    title: 'Usługa niedostępna w Twoim regionie',
    h1: 'Nie jesteśmy jeszcze dostępni w Twoim regionie',
    body: 'Przepraszamy, zrfeng.top nie oferuje usług w Twoim regionie.',
    note: 'Jeśli uważasz, że to pomyłka, możesz kontynuować:',
    en: 'Kontynuuj po angielsku',
    zh: 'Przejdź do strony chińskiej',
    contact: 'Masz pytania? Napisz do nas:',
  },
  tr: {
    title: 'Bölgenizde hizmet vermiyoruz',
    h1: 'Bölgenizde henüz hizmet vermiyoruz',
    body: 'Üzgünüz, zrfeng.top şu anda bölgenizde hizmet vermiyor.',
    note: 'Bunun bir hata olduğunu düşünüyorsanız yine de devam edebilirsiniz:',
    en: 'İngilizce devam et',
    zh: 'Çince siteye git',
    contact: 'Sorularınız mı var? Bize yazın:',
  },
  ar: {
    title: 'الخدمة غير متوفرة في منطقتك',
    h1: 'لسنا متاحين في منطقتك بعد',
    body: 'عذرًا، لا يقدّم zrfeng.top الخدمة في منطقتك حاليًا.',
    note: 'إذا كنت تعتقد أن هذا خطأ، يمكنك المتابعة على أي حال:',
    en: 'المتابعة باللغة الإنجليزية',
    zh: 'الانتقال إلى الموقع الصيني',
    contact: 'هل لديك أسئلة؟ راسلنا:',
  },
  vi: {
    title: 'Không khả dụng ở khu vực của bạn',
    h1: 'Chúng tôi chưa cung cấp dịch vụ tại khu vực của bạn',
    body: 'Xin lỗi, zrfeng.top hiện chưa cung cấp dịch vụ tại khu vực của bạn.',
    note: 'Nếu bạn cho rằng đây là nhầm lẫn, bạn vẫn có thể tiếp tục:',
    en: 'Tiếp tục bằng tiếng Anh',
    zh: 'Đến trang tiếng Trung',
    contact: 'Có thắc mắc? Liên hệ với chúng tôi:',
  },
  th: {
    title: 'ไม่พร้อมให้บริการในภูมิภาคของคุณ',
    h1: 'เรายังไม่เปิดให้บริการในภูมิภาคของคุณ',
    body: 'ขออภัย zrfeng.top ยังไม่ให้บริการในภูมิภาคของคุณในขณะนี้',
    note: 'หากคุณคิดว่านี่เป็นข้อผิดพลาด คุณสามารถดำเนินการต่อได้:',
    en: 'ดำเนินการต่อเป็นภาษาอังกฤษ',
    zh: 'ไปที่เว็บไซต์ภาษาจีน',
    contact: 'มีคำถาม? ติดต่อเรา:',
  },
  id: {
    title: 'Tidak tersedia di wilayah Anda',
    h1: 'Kami belum tersedia di wilayah Anda',
    body: 'Maaf, zrfeng.top belum menyediakan layanan di wilayah Anda.',
    note: 'Jika menurut Anda ini keliru, Anda tetap bisa melanjutkan:',
    en: 'Lanjutkan dalam bahasa Inggris',
    zh: 'Buka situs bahasa Mandarin',
    contact: 'Ada pertanyaan? Hubungi kami:',
  },
  ms: {
    title: 'Tidak tersedia di rantau anda',
    h1: 'Kami belum tersedia di rantau anda',
    body: 'Maaf, zrfeng.top belum menyediakan perkhidmatan di rantau anda.',
    note: 'Jika anda fikir ini satu kesilapan, anda masih boleh meneruskan:',
    en: 'Teruskan dalam bahasa Inggeris',
    zh: 'Pergi ke laman Cina',
    contact: 'Ada soalan? Hubungi kami:',
  },
  sv: {
    title: 'Inte tillgängligt i din region',
    h1: 'Vi är ännu inte tillgängliga i din region',
    body: 'Tyvärr erbjuder zrfeng.top ingen tjänst i din region just nu.',
    note: 'Om du tror att detta är fel kan du fortsätta ändå:',
    en: 'Fortsätt på engelska',
    zh: 'Gå till den kinesiska webbplatsen',
    contact: 'Frågor? Kontakta oss:',
  },
  hi: {
    title: 'आपके क्षेत्र में उपलब्ध नहीं',
    h1: 'हम अभी आपके क्षेत्र में उपलब्ध नहीं हैं',
    body: 'क्षमा करें, zrfeng.top अभी आपके क्षेत्र में सेवा नहीं देता है।',
    note: 'अगर आपको लगता है कि यह गलती है, तो आप फिर भी आगे बढ़ सकते हैं:',
    en: 'अंग्रेज़ी में जारी रखें',
    zh: 'चीनी साइट पर जाएँ',
    contact: 'कोई सवाल? हमसे संपर्क करें:',
  },
};

/** 提示页上的联系方式（站点本身访问不了，只能走邮箱） */
const REGION_CONTACT_EMAIL = 'summer@zrfeng.top';

/** 国家/地区 → 提示页语言代码 */
function regionLang(country) {
  const c = String(country || '').toUpperCase();
  return REGION_LANG_BY_COUNTRY[c] || 'en';
}

function escHtml(s) {
  return String(s == null ? '' : s)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

/** 「暂未开通」提示页：纯服务端渲染，不依赖任何外部资源 */
/* ---------------------- 404 界面 ---------------------- */

const NOTFOUND_TEXT = {
  zh: {
    title: '404 · 页面不存在',
    h1: '页面不存在',
    body: '你访问的页面已经下线，或者从来就不存在。',
    back: '返回首页',
  },
  zh_hant: {
    title: '404 · 頁面不存在',
    h1: '頁面不存在',
    body: '你訪問的頁面已經下線，或者從來就不存在。',
    back: '返回首頁',
  },
  en: {
    title: '404 · Page Not Found',
    h1: 'Page not found',
    body: 'The page you are looking for is offline, or never existed.',
    back: 'Back to home',
  },
};

/** 语种：站在哪个语种目录下就跟着走，根路径再按 Cookie / 账户地区判断 */
function langForPath(request, path) {
  if (path === '/en_us' || path.startsWith('/en_us/')) return 'en';
  if (path === '/zh_cn' || path.startsWith('/zh_cn/')) return 'zh';
  return pickLang(request) || 'zh';
}

/* ---------------------- 中英选择页 ---------------------- */



/**
 * 404 界面：站点自己的页面，不是浏览器那张「未找到」。
 *
 * 样式完全交给 /android.css —— 和站内其他页面同一套主题。
 * 站点现在只有「原生安卓」一套（Material You / MD3）：surface 卡片、12~28 圆角、
 * Roboto + 思源黑体、primary 色填充按钮。旧的亮色 / 暗色已下线。
 */
function notFoundPageHtml(lang) {
  const t = NOTFOUND_TEXT[lang] || NOTFOUND_TEXT.zh;
  const home = LANG_SITE[lang] || LANG_SITE.zh;
  const htmlLang = lang === 'en' ? 'en' : lang === 'zh_hant' ? 'zh-Hant' : 'zh-CN';
  return `<!DOCTYPE html>
<html lang="${htmlLang}">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<meta name="robots" content="noindex">
<script>/* 主题固定为「原生安卓」；旧的亮色 / 暗色已下线 */(function(){document.documentElement.setAttribute('data-theme','android');})();</script>
<title>${escHtml(t.title)} · zrfeng.top</title>
<link rel="stylesheet" href="/android.css">
<style>
  *{margin:0;padding:0;box-sizing:border-box}
  body{min-height:100vh;display:flex;align-items:center;justify-content:center;padding:24px;
    background:#050807;color:#e8f5ee;
    font-family:system-ui,-apple-system,"Segoe UI",Roboto,"Helvetica Neue",Arial,sans-serif;line-height:1.7}
  /* 兜底样式；android 主题由 /android.css 接管 */
  .nf{width:100%;max-width:420px;padding:34px 26px 28px;text-align:center;
    background:rgba(10,18,14,.85);border:1px solid rgba(0,255,140,.35);border-radius:28px}
  .nf .num{font-size:72px;font-weight:800;line-height:1;letter-spacing:3px;color:#00ff8c;
    font-family:ui-monospace,Menlo,Consolas,monospace}
  .nf h1{font-size:20px;font-weight:700;margin:16px 0 8px}
  .nf p{font-size:14px;color:#9fb8ab;margin-bottom:26px}
  .nf a{display:inline-flex;align-items:center;justify-content:center;
    min-height:44px;padding:0 28px;border-radius:999px;
    background:#00ff8c;color:#050807;font-size:14px;font-weight:600;
    text-decoration:none;transition:opacity .15s}
  .nf a:active{opacity:.85}
  .nf .site{margin-top:20px;font-size:11px;letter-spacing:1.5px;color:#3d5a4b;
    font-family:ui-monospace,Menlo,Consolas,monospace}
  /* 浅色主题 */
  html[data-theme="light"] .nf{background:#fff;border-color:rgba(90,180,224,.38)}
  html[data-theme="light"] .nf .num{color:#66ccff}
  html[data-theme="light"] .nf p{color:#5a7a68}
  html[data-theme="light"] .nf a{background:#66ccff;color:#fff}
  html[data-theme="light"] .nf .site{color:#7d9a8b}
  /* 原生安卓（Material You / MD3）：数字与按钮都用主题里的 primary 色 */
  html[data-theme="android"] .nf .num{color:var(--md-primary)}
  html[data-theme="android"] .nf a{background:var(--md-primary);color:var(--md-on-primary)}
  html[data-theme="android"] .nf .site{color:var(--md-outline)}
  html[data-theme="android"] .nf p{color:var(--md-on-surface-var)}
</style>
</head>
<body>
  <div class="nf card">
    <div class="num">404</div>
    <h1>${escHtml(t.h1)}</h1>
    <p>${escHtml(t.body)}</p>
    <a href="${home}">${escHtml(t.back)}</a>
    <div class="site">zrfeng.top</div>
  </div>
</body>
</html>`;
}

/** 404 响应（状态码就是 404，不缓存） */
function notFoundResponse(request, path) {
  return new Response(notFoundPageHtml(langForPath(request, path)), {
    status: 404,
    headers: {
      'content-type': 'text/html; charset=utf-8',
      'cache-control': 'no-store',
    },
  });
}

function regionPageHtml(lang, country) {
  const t = REGION_TEXT[lang] || REGION_TEXT.en;
  const rtl = lang === 'ar' ? ' dir="rtl"' : '';
  return `<!DOCTYPE html>
<html lang="${escHtml(lang)}"${rtl}>
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<meta name="robots" content="noindex">
<title>${escHtml(t.title)} · zrfeng.top</title>
<style>
  *{margin:0;padding:0;box-sizing:border-box}
  body{min-height:100vh;display:flex;align-items:center;justify-content:center;padding:24px;
    background:#050807;color:#e8f5ee;font-family:system-ui,-apple-system,"Segoe UI",Roboto,"Helvetica Neue",Arial,sans-serif;
    line-height:1.7}
  .box{max-width:520px;width:100%;text-align:center}
  .globe{font-size:40px;margin-bottom:18px;opacity:.85}
  h1{font-size:22px;font-weight:700;margin-bottom:12px;color:#e8f5ee}
  p{font-size:14px;color:#9fb8ab;margin-bottom:8px}
  .note{font-size:13px;color:#6d8a7b;margin:22px 0 10px}
  .mail a{font-size:13px;color:#00ff8c;text-decoration:none;border-bottom:1px solid rgba(0,255,140,.35)}
  .code{margin-top:26px;font-size:11px;color:#3d5a4b;letter-spacing:1px;font-family:ui-monospace,Menlo,Consolas,monospace}
</style>
</head>
<body>
  <div class="box">
    <div class="globe">🌐</div>
    <h1>${escHtml(t.h1)}</h1>
    <p>${escHtml(t.body)}</p>
    <div class="note">${escHtml(t.contact)}</div>
    <div class="mail"><a href="mailto:${escHtml(REGION_CONTACT_EMAIL)}">${escHtml(REGION_CONTACT_EMAIL)}</a></div>
    <div class="code">REGION ${escHtml(String(country || '').toUpperCase() || 'UNKNOWN')}</div>
  </div>
</body>
</html>`;
}

/**
 * 中文站聊天室下架提示页（ZH_CHAT_ENABLED = false 时返回）。
 *
 * 和 regionPageHtml 共用同一套视觉：深色底、居中卡片、图标 + 一句解释。
 * 文案写死中文 —— 这页只出现在 /zh_cn/chat，看的人本来就选了中文站。
 * 不提供「继续访问」入口：这是下架，不是限流。
 */
function zhChatOfflineHtml() {
  return `<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<meta name="robots" content="noindex">
<title>地域限制 · zrfeng.top</title>
<style>
  *{margin:0;padding:0;box-sizing:border-box}
  body{min-height:100vh;display:flex;align-items:center;justify-content:center;padding:24px;
    background:#050807;color:#e8f5ee;font-family:system-ui,-apple-system,"Segoe UI",Roboto,"PingFang SC","Microsoft YaHei",sans-serif;
    line-height:1.7}
  .box{max-width:520px;width:100%;text-align:center}
  .globe{font-size:40px;margin-bottom:18px;opacity:.85}
  h1{font-size:22px;font-weight:700;margin-bottom:12px;color:#e8f5ee}
  p{font-size:14px;color:#9fb8ab;margin-bottom:8px}
  .note{font-size:13px;color:#6d8a7b;margin:22px 0 10px}
  .mail a{font-size:13px;color:#00ff8c;text-decoration:none;border-bottom:1px solid rgba(0,255,140,.35)}
  .back{margin-top:26px;display:flex;gap:10px;justify-content:center;flex-wrap:wrap}
  .back a{font-size:13px;padding:9px 16px;border-radius:9px;text-decoration:none;
    border:1px solid rgba(0,255,140,.35);color:#00ff8c;background:rgba(0,255,140,.06)}
  .code{margin-top:26px;font-size:11px;color:#3d5a4b;letter-spacing:1px;font-family:ui-monospace,Menlo,Consolas,monospace}
</style>
</head>
<body>
  <div class="box">
    <div class="globe">🌏</div>
    <h1>此功能在您所在地区不可用</h1>
    <p>聊天室目前未在中文站开放。</p>
    <p>你仍可继续使用本站的其他功能。</p>
    <div class="note">如有疑问，请联系我们：</div>
    <div class="mail"><a href="mailto:${escHtml(REGION_CONTACT_EMAIL)}">${escHtml(REGION_CONTACT_EMAIL)}</a></div>
    <div class="back">
      <a href="/zh_cn/">返回首页</a>
      <a href="/zh_cn/guide/">返回导航</a>
    </div>
    <div class="code">REGION RESTRICTED · CHAT · ZH_CN</div>
  </div>
</body>
</html>`;
}

/** 请求是不是中文站的聊天室页面 */
function isZhChatPath(path) {
  return path === '/zh_cn/chat' || path === '/zh_cn/chat/' || path.indexOf('/zh_cn/chat/') === 0;
}

/**
 * 中文站聊天室下架拦截。
 *   1) 开关关着且命中 /zh_cn/chat → 返回提示页（403，和地区准入同样语义）
 *   2) 带 ?chat=allow → 放行这一次，方便自己维护时进去看
 *   3) 其他情况一律不插手（英文站 / API / 静态资源都不碰）
 */
function handleZhChatGate(request, url) {
  if (ZH_CHAT_ENABLED) return null;
  if (!isZhChatPath(url.pathname)) return null;

  if ((url.searchParams.get('chat') || '').toLowerCase() === 'allow') {
    const clean = new URL(url.toString());
    clean.searchParams.delete('chat');
    return new Response(null, {
      status: 302,
      headers: { location: clean.pathname + clean.search, 'cache-control': 'no-store' },
    });
  }

  return new Response(zhChatOfflineHtml(), {
    status: 403,
    headers: {
      'content-type': 'text/html; charset=utf-8',
      'cache-control': 'no-store',
      'x-zrfeng-zh-chat': 'off',
    },
  });
}

/** 手动放行用的会话级 Cookie。
 *   1) 名字和老版本的 zrfeng-region 不同 —— 浏览器里那些 180 天的旧 Cookie 直接失效，
 *      不会再出现「以前点过一次，之后到哪都能进」的情况；
 *   2) 不设 Max-Age/Expires —— 关掉浏览器即失效（会话 Cookie），不落盘长期生效。
 */
const REGION_PASS_COOKIE = 'zrfeng-pass';

/** 是否持有手动放行（只认会话 Cookie 的 zrfeng-pass=1） */
function regionBypassed(request, country) {
  const v = readCookie(request.headers.get('Cookie'), REGION_PASS_COOKIE);
  return v === '1';
}

/** ?region=allow：放行这次访问（限当前地区、24 小时），然后跳回去掉参数的原路径 */
function handleRegionAllow(request, url) {
  if ((url.searchParams.get('region') || '').toLowerCase() !== 'allow') return null;

  const clean = new URL(url.toString());
  clean.searchParams.delete('region');

  const res = new Response(null, { status: 302, headers: { location: clean.toString(), 'cache-control': 'no-store' } });
  // 会话 Cookie：不设 Max-Age，关掉浏览器就没了
  res.headers.append('set-cookie', REGION_PASS_COOKIE + '=1; Path=/; SameSite=Lax');
  // 顺手记住这次选的语种，免得之后访问根路径又按地区默认值跑偏
  const p = clean.pathname;
  const picked = p === '/en_us' || p.indexOf('/en_us/') === 0 ? 'en'
    : p === '/zh_cn' || p.indexOf('/zh_cn/') === 0 ? 'zh' : null;
  if (picked) {
    res.headers.append(
      'set-cookie',
      LANG_COOKIE + '=' + picked + '; Path=/; Max-Age=' + LANG_COOKIE_MAX_AGE + '; SameSite=Lax'
    );
  }
  return res;
}

/** 只有中国大陆和美国放行；其他地区返回提示页，除非用户点过「继续访问」 */
function handleRegionGate(request, url) {
  // 开关在文件上方的 REGION_GATE_ENABLED；关掉时直接放行，
  // 提示页 regionPageHtml 与地区语言表原样保留，随时能重新启用。
  if (!REGION_GATE_ENABLED) return null;

  const country = String((request.cf && request.cf.country) || '').toUpperCase();

  // 白名单：只有中国大陆和美国放行，识别不到地区的请求同样按「未开通」处理
  if (country === 'CN' || country === 'US') return null;
  if (regionBypassed(request, country)) return null;

  return new Response(regionPageHtml(regionLang(country), country), {
    status: 403,
    headers: {
      'content-type': 'text/html; charset=utf-8',
      'cache-control': 'no-store',
      vary: 'CF-IPCountry',
      'x-zrfeng-region': country || 'UNKNOWN',
      'x-zrfeng-gate': 'block',
    },
  });
}

/**
 * 旧地址（以前中文站直接挂在根目录）→ 301 到语种目录。
 *
 * 不看 IP。账户地区 / 本机语种都没选过时默认进英文站 ——
 * 以前会先给一张中英选择页，现在直接落地，少一层拦截。
 */
async function handleLegacyRedirect(request, url, env) {
  const path = url.pathname;
  // 已经站在某个语种目录里 → 原样放行
  if (langOfPath(path)) return null;

  const lang = await resolveSiteLang(request, env);
  // 没登录、本机也没选过语种 → 默认英文（全球通用语言）。
  // 以前这里会返回中英选择页，现在直接落到英文站，不再拦一层。
  const dest = new URL(url.toString());
  const rest = path === '/' || path === '/index.html' ? '/' : path;
  const base = (LANG_SITE[lang] || LANG_SITE.en).replace(/\/$/, '');
  dest.pathname = lang ? base + rest : LANG_SITE.en.replace(/\/$/, '') + rest;
  return redirectTo(dest.toString(), null, 301);
}

/* ---------------------- 接口文案的英文化 ---------------------- */

/**
 * 英文站（/en_us/）用的是同一套 /api/*，所以服务端返回的提示语也要跟着换语种，
 * 否则状态栏、登录报错还是中文。
 *
 * 判定顺序：Cookie（点过「中文 / English」或被地区跳转写过）→ ?lang= → Accept-Language。
 * 没有英文化词条的一律原样返回中文，宁可保留原文也不要给出半截翻译。
 */
function resolveLang(request) {
  const url = new URL(request.url);
  const q = (url.searchParams.get('lang') || '').toLowerCase();
  if (SITE_LANGS.indexOf(q) >= 0) return q;

  // 页面自己发的 /api 请求：Referer 落在哪个语种目录就以哪边为准。
  // 这一步必须排在 Cookie 和浏览器语言前面 —— 中文用户在英文站上浏览时，
  // 浏览器语言是 zh、Cookie 也可能没有，但界面是英文，状态栏文案也得跟着英文。
  const ref = request.headers.get('Referer') || '';
  if (ref) {
    try {
      const r = new URL(ref);
      const byRef = langOfPath(r.pathname);
      if (byRef) return byRef;
    } catch {
      /* 坏 Referer 忽略，继续往下判断 */
    }
  }

  const cookie = readCookie(request.headers.get('Cookie'), LANG_COOKIE);
  if (SITE_LANGS.indexOf(cookie) >= 0) return cookie;

  const al = (request.headers.get('Accept-Language') || '').toLowerCase();
  if (!al) return 'en';
  const first = al.split(',')[0].trim();
  if (first.startsWith('zh-tw') || first.startsWith('zh-hk') || first.startsWith('zh-hant')) return 'zh_hant';
  if (first.startsWith('zh')) return 'zh';
  return 'en';
}

/** 完整匹配的词条（面向普通访客的路径：登录注册、工单、公告、下载门控） */
const EN_MESSAGES = {
  '该账户有被劫持的风险': 'This account is at risk of being hijacked',
  '账户正常': 'Account active',
  '登录以享受服务': 'Sign in to continue',
  '未激活': 'Inactive',
  '账户异常': 'Account restricted',
  '已到期': 'Expired',
  '已解封': 'Unbanned',
  'theme 只能是 light、dark 或 android': 'theme must be light, dark or android',
  'enabled 必须是 true 或 false': 'enabled must be true or false',
  '二次验证已开启': 'Two-factor verification enabled',
  '二次验证已关闭': 'Two-factor verification disabled',
  '请填写你当前居住的详细地址': 'Please enter the full address where you currently live',
  '请先填写当前居住的地址': 'Please enter the address where you currently live first',
  '地址太短了，请写详细一些': 'That address is too short — please be more specific',
  '这个地址看起来不像是真实住址，请如实填写': 'That does not look like a real address — please enter your actual address',
  '本网站暂时不提供中国大陆聊天室': 'This website does not currently offer its chat room in mainland China',
  '审核服务暂时不可用，请稍后再试': 'The verification service is temporarily unavailable — please try again later',
  '审核服务未配置（缺少 Workers AI 绑定），请联系管理员': 'Verification is not configured (Workers AI binding missing) — please contact the administrator',
  '提交次数太多了，请过一小时再试': 'Too many attempts — please try again in an hour',
  '验证通过': 'Verification passed',
  '已通过验证': 'Already verified',
  '账号或密码错误': 'Incorrect account or password',
  '请输入账号和密码': 'Please enter your account and password',
  '请输入用户名或邮箱': 'Please enter your username or email',
  '请输入邮箱': 'Please enter your email',
  '请输入密码': 'Please enter your password',
  '邮箱格式不正确': 'Invalid email address',
  '邮箱长度超出限制': 'Email address is too long',
  '密码至少 6 位': 'Password must be at least 6 characters',
  '密码过长': 'Password is too long',
  '密码不正确': 'Incorrect password',
  '密码已重设，请用新密码登录': 'Password reset. Please log in with your new password',
  '用户名需 3-20 位，仅字母数字下划线连字符': 'Username must be 3–20 characters: letters, digits, underscore or hyphen only',
  '该用户名已被注册': 'That username is already taken',
  '该用户名已被占用': 'That username is already taken',
  '该用户名刚被占用，请重新发起修改': 'That username was just taken. Please start the change again',
  '该用户名为系统保留，请换一个': 'That username is reserved. Please choose another',
  '该邮箱已被注册': 'That email is already registered',
  '该邮箱已被其他账户使用': 'That email is used by another account',
  '该邮箱已注销，不可再次注册': 'That email was deleted and cannot be registered again',
  '该邮箱已注销，不可使用': 'That email was deleted and cannot be used',
  '该账户已被封禁': 'This account is banned',
  '该账户已被封禁，请联系管理员': 'This account is banned. Please contact the admin',
  '该账户已被封禁，请先解封再设为管理员': 'This account is banned. Unban it before making it an admin',
  '该账户没有绑定邮箱，无法发送确认邮件': 'This account has no email bound, so no confirmation email can be sent',
  '该账户没有绑定邮箱，无法通过邮箱验证': 'This account has no email bound, so it cannot be verified by email',
  '该账户还没有邮箱，请使用「添加邮箱」': 'This account has no email yet. Use “Add email”',
  '该账户已有邮箱，请使用「更改邮箱」': 'This account already has an email. Use “Change email”',
  '账户不存在': 'Account does not exist',
  '账户已注销': 'Account deleted',
  '账户试用期已到，请联系管理员以激活账户': 'Your trial has ended. Please contact the admin to activate your account',
  '管理员账户不可注销': 'Admin accounts cannot be deleted',
  '试用账户不可注销': 'Trial accounts cannot be deleted',
  '验证码不正确': 'Incorrect verification code',
  '验证码已过期，请重新获取': 'Verification code expired. Please request a new one',
  '验证码刚发过，请稍后再试': 'A code was just sent. Please try again shortly',
  '验证码刚发过，请稍后再试或查看邮箱': 'A code was just sent. Please wait or check your inbox',
  '验证码已发送，请查收邮件（含垃圾箱）': 'Verification code sent. Please check your inbox (including spam)',
  '确认码不正确': 'Incorrect confirmation code',
  '确认码已过期，请重新获取': 'Confirmation code expired. Please request a new one',
  '确认码刚发过，请稍后再试或查看邮箱': 'A code was just sent. Please wait or check your inbox',
  '请输入 6 位验证码': 'Please enter the 6-digit verification code',
  '请输入 6 位确认码': 'Please enter the 6-digit confirmation code',
  '请输入恢复代码': 'Please enter your recovery code',
  '恢复代码不正确': 'Incorrect recovery code',
  '请输入密钥': 'Please enter the key',
  '请输入访问密钥': 'Please enter the access key',
  '验证已过期，请重新登录': 'Verification expired. Please log in again',
  '登录票据无效，请重新登录': 'Invalid login ticket. Please log in again',
  '验证通过，登录成功': 'Verified. You are now logged in',
  '登录成功': 'Logged in',
  '注册成功': 'Registered successfully',
  '尝试次数过多，请重新获取验证码': 'Too many attempts. Please request a new code',
  '尝试次数过多，请重新获取确认码': 'Too many attempts. Please request a new confirmation code',
  '邮件服务未配置，请联系管理员': 'Email service is not configured. Please contact the admin',
  '邮件发送失败': 'Failed to send email',
  '邮件发送异常': 'Email sending error',
  '请先登录': 'Please log in first',
  '请先登录后再下载': 'Please log in before downloading',
  '无权访问，仅管理员可用': 'Access denied. Admins only',
  '工单编号不正确': 'Invalid ticket ID',
  '找不到这条工单': 'Ticket not found',
  '这不是你提交的工单，不能在这里回复': 'This ticket is not yours, so you cannot reply here',
  '请先写点什么再发送': 'Please write something first',
  '请填写标题和正文内容': 'Please fill in both title and body',
  '工单已提交，我会尽快查看。': 'Ticket submitted. I will look into it soon.',
  '回复已发送': 'Reply sent',
  '回复没能保存，请稍后再试': 'Could not save the reply. Please try again later',
  '参数不正确': 'Invalid parameters',
  '不支持的邮箱操作': 'Unsupported email action',
  '不支持的修改类型': 'Unsupported change type',
  '接口不存在': 'Endpoint not found',
  '服务器内部错误': 'Internal server error',
  '请选择开始时间和结束时间': 'Please choose a start and end time',
  '结束时间必须晚于开始时间': 'End time must be later than start time',
  '封禁结束时间必须晚于开始时间': 'Ban end time must be later than start time',
  '维护时段最长 30 天': 'A maintenance window cannot exceed 30 days',
  '访问密钥长度需在 4–64 个字符之间': 'Access key must be 4–64 characters',
  '没能记录，请稍后再试': 'Could not save it. Please try again later',
  '缺少文件内容': 'Missing file content',
  '缺少用户名': 'Missing username',
  '账户异常': 'Account restricted',
  '账户正常': 'Account active',
  // 账户锁定 / 删除邮箱
  '密码错误次数过多，账户已锁定 10 分钟':
    'Too many wrong passwords. The account is locked for 10 minutes',
  '该账户没有绑定邮箱，无需删除': 'This account has no email bound, nothing to delete',
  '试用账户不能删除邮箱': 'Trial accounts cannot delete their email',
  '该账户没有绑定邮箱': 'This account has no email bound',
  '邮箱已删除，账户已回到未激活状态': 'The email was deleted; the account is unverified again',
  '验证码已发送到 ': 'A verification code was sent to ',
  '登录以享受服务': 'Log in to use this site',
  '未激活，试用期已到': 'Trial period over',
  '人机验证未通过，请重试': 'Human verification failed. Please try again',
  '人机验证答案不正确': 'Incorrect verification answer',
  '我们无法认证你的身份，请输入管理员给你的密钥，以帮助我们确认身份':
    'We could not verify your identity. Please enter the key the admin gave you so we can confirm it is you',
  '密钥不正确': 'Incorrect key',
  '尝试次数过多，请重新登录': 'Too many attempts. Please log in again',
  '尝试次数过多，请重新获取': 'Too many attempts. Please request a new one',
  '发送过于频繁，请稍后再试': 'Sending too often. Please try again later',
  '提交得太频繁了，请等一分钟再试': 'Too many submissions. Please wait a minute and try again',
  '工单没能保存，请稍后再试': 'Could not save the ticket. Please try again later',
  '如果该账户存在且绑定了邮箱，验证码已发送，请查收':
    'If that account exists and has an email bound, a code has been sent. Please check your inbox',
  '恢复代码格式不正确': 'Invalid recovery code format',
  '当前邮箱已验证，请输入新的邮箱地址': 'Your current email is already verified. Please enter a new address',
  '新邮箱与当前邮箱相同': 'The new email is the same as the current one',
  '新用户名与当前用户名相同': 'The new username is the same as the current one',
  '请先验证当前邮箱': 'Please verify your current email first',
  '文件尚未上传，请联系管理员': 'The file has not been uploaded yet. Please contact the admin',
  '标题或正文里没有实际文字（全是数字或标点），这条已按垃圾工单销毁。':
    'The title or body has no actual text (only digits or punctuation), so this ticket was discarded as spam.',
  '公告已发布': 'Notice published',
  '已删除该公告': 'Notice deleted',
};

/** 带可变尾部/前缀的词条：命中前缀后拼上剩下的原文 */
const EN_PREFIXES = [
  ['这是一台新设备，验证码已发送到 ', 'This is a new device. A verification code was sent to '],
  ['验证码已重新发送到 ', 'Verification code re-sent to '],
  ['验证码已发送到 ', 'Verification code sent to '],
  ['确认码已发送到 ', 'Confirmation code sent to '],
  ['维护时间已设置（', 'Maintenance scheduled ('],
  ['已清空 ', 'Cleared '],
  ['标题至少要 ', 'Title must be at least '],
  ['正文至少要 ', 'Body must be at least '],
  ['回复太长了，最多 ', 'Reply is too long (max '],
  ['警告内容最多 ', 'Warning text is too long (max '],
  ['标题太长了，最多 ', 'Title is too long (max '],
  ['地址太长了，最多 ', 'Address is too long (max '],
  ['标题最多 ', 'Title must be at most '],
  ['正文太长了，最多 ', 'Body is too long (max '],
  ['文件过大（上限 ', 'File too large (limit '],
  ['今天收到的工单太多了，请明天再来（每日上限 ', 'Too many tickets today. Please come back tomorrow (daily limit '],
  ['正文最多 ', 'Body must be at most '],
];

/** 试用期倒计时这类带数字的标签，用正则单独处理（尾部还有量词「天」） */
const EN_LABEL_RULES = [
  [/^未激活，试用期仅剩(\d+)天$/, (m) => 'Inactive, trial ends in ' + m[1] + ' days'],
  [/^未激活，试用期仅剩(\d+)天/, (m) => 'Inactive, trial ends in ' + m[1] + ' days'],
];

/** 单条文案英文化；翻不出来就原样返回中文 */
function localizeText(text, lang) {
  if (lang !== 'en') return text;
  const s = String(text);
  const exact = EN_MESSAGES[s];
  if (exact) return exact;
  for (const [re, fn] of EN_LABEL_RULES) {
    const m = s.match(re);
    if (m) return fn(m);
  }
  for (const [pre, en] of EN_PREFIXES) {
    if (s.startsWith(pre)) return en + s.slice(pre.length);
  }
  return s;
}

/**
 * 把 /api/* 的 JSON 响应里用户会看到的文案换成英文。
 * 只动 message / error / detail / hint 和 account.label 这几个字段，其余原样。
 * 不是 JSON、或者语种是中文，直接原响应返回（零开销穿透）。
 */
async function localizeResponse(res, request) {
  const lang = resolveLang(request);
  // 简体站不用动；英文走词表翻译；繁体走字符对照转换。
  if (lang !== 'en' && lang !== 'zh_hant') return res;
  const ct = res.headers.get('content-type') || '';
  if (!ct.includes('application/json')) return res;

  let data = null;
  try {
    data = await res.clone().json();
  } catch {
    return res;
  }
  if (!data || typeof data !== 'object') return res;

  // 按语种选转换函数：
  //   en      → 查 EN_MESSAGES 词表（247 条中文提示的英化）
  //   zh_hant → 用前面那份简繁对照表逐字转（简体站写的中文提示直接繁化）
  const conv = lang === 'zh_hant' ? (x) => toTraditional(x) : (x) => localizeText(x, lang);

  let changed = false;
  for (const key of ['message', 'error', 'detail', 'hint']) {
    if (typeof data[key] === 'string') {
      const out = conv(data[key]);
      if (out !== data[key]) {
        data[key] = out;
        changed = true;
      }
    }
  }
  if (data.account && typeof data.account === 'object' && typeof data.account.label === 'string') {
    const out = conv(data.account.label);
    if (out !== data.account.label) {
      data.account.label = out;
      changed = true;
    }
  }
  if (!changed) return res;

  const headers = new Headers(res.headers);
  headers.delete('content-length');
  return new Response(JSON.stringify(data), {
    status: res.status,
    statusText: res.statusText,
    headers,
  });
}

/* ========================== 主入口 ========================== */

async function handleRequest(request, env) {
    const url = new URL(request.url);
    const path = url.pathname;
    const ip = request.headers.get('CF-Connecting-IP') || '';
    const method = request.method;

    // 所有 API 都不缓存
    if (path.startsWith('/api/')) {
      /* CSRF 纵深防御：状态变更（POST）要求 Origin 属于本站。
       *
       * 第一层早就是 SameSite=Lax（跨站 POST 不携带 cookie），
       * 这里再加一层：万一哪天 SameSite 被绕过、或某个接口被误改成 GET，
       * Origin 校验还能兜住。
       *
       * 放行规则：
       *   · 没有 Origin 头 → 放行（同源表单、curl、部分老浏览器不发 Origin）
       *   · Origin 是本站     → 放行
       *   · 其他             → 拒绝
       * 只校验 POST / PUT / DELETE / PATCH；GET 不改状态，不拦。
       */
      if (method !== 'GET' && method !== 'HEAD' && method !== 'OPTIONS') {
        const origin = request.headers.get('Origin');
        if (origin) {
          let host = '';
          try { host = new URL(origin).host; } catch { host = ''; }
          const selfHost = new URL(request.url).host;
          // 允许本站主域及其子域（www / 裸域）
          const siteHost = (env.SITE_HOST || 'zrfeng.top').toLowerCase();
          const okHost = host === selfHost
            || host === siteHost
            || host === 'www.' + siteHost;
          if (!okHost) {
            return json({ ok: false, message: '请求来源不合法' }, 403);
          }
        }
      }

      // 诊断接口：不需要任何密钥即可访问，用于确认绑定与配置是否就绪。
      // 只报告「有没有」，绝不回显任何密钥内容。
      if (path === '/api/health' && method === 'GET') {
        const report = {
          ok: true,
          kv: { bound: !!env.USERS, working: false, error: null },
          secrets: {
            SESSION_SECRET: !!env.SESSION_SECRET,
            ADMIN_USERNAME: !!env.ADMIN_USERNAME,
            ADMIN_PASSWORD: !!env.ADMIN_PASSWORD,
            ADMIN_EMAIL: !!env.ADMIN_EMAIL,
            TRIAL_ACCOUNT: !!env.TRIAL_ACCOUNT,
            TRIAL_PASSWORD: !!env.TRIAL_PASSWORD,
            RESEND_API_KEY: !!env.RESEND_API_KEY,
            MAIL_FROM: !!env.MAIL_FROM,
            TURNSTILE_SECRET: !!env.TURNSTILE_SECRET,
          },

        };

        // 真正读写一次 KV，确认绑定可用（而不只是存在）
        if (env.USERS) {
          try {
            const probe = 'health:' + Date.now();
            await env.USERS.put(probe, 'ok', { expirationTtl: 60 });
            const back = await env.USERS.get(probe);
            await env.USERS.delete(probe);
            report.kv.working = back === 'ok';
            if (!report.kv.working) report.kv.error = '写入成功但读取不一致';
          } catch (e) {
            report.kv.error = String(e && e.message ? e.message : e).slice(0, 200);
          }
        } else {
          report.kv.error = '未绑定 USERS，请检查 wrangler.toml 的 kv_namespaces';
        }

        // 检查站内下载文件是否已上传
        const novel = await readNovelFile(env);
        report.novelFile = {
          uploaded: !!novel,
          name: novel ? novel.name : null,
          size: novel ? Number(novel.size) || 0 : 0,
        };

        // 整体是否可对外服务
        report.ready = report.kv.working && !!env.SESSION_SECRET;
        if (!report.ready && report.novelFile.uploaded) report.ready = false;

        const missing = [];
        if (!report.kv.working) missing.push('KV 绑定(USERS)');
        if (!env.SESSION_SECRET) missing.push('SESSION_SECRET');
        report.missing = missing;
        // 文件没上传不影响站点运行，只作为提示
        report.warnings = report.novelFile.uploaded ? [] : ['站内下载文件尚未上传'];

        return json(report);
      }

      /* GitHub 是否可达：赞助页那张 Star 卡片用它显示 Online / Offline。
       *
       * 为什么放服务端：浏览器没法直接探测 github.com —— 跨域请求会被 CORS 拦掉，
       * 就算 no-cors 也拿不到状态码，只能"请求发出去了"当作成功，区分不了 200 / 500。
       * Worker 这边有出网能力，探测结果还顺便能带 HTTP 状态码。
       *
       * 缓存 60 秒（Cache API）：赞助页被刷、多人同时打开时不会把 github.com 打爆，
       * 也不会因为 GitHub 偶尔抖动就来回闪烁。探测本身 3 秒超时，失败就判 offline。
       */
      if (path === '/api/github/status' && method === 'GET') {
        return await handleGithubStatus();
      }

      // SESSION_SECRET 必须存在，否则签名不安全
      if (!env.SESSION_SECRET) {
        return json(
          { ok: false, message: '服务端未配置 SESSION_SECRET，请先完成部署配置' },
          500
        );
      }

      try {
        if (path === '/api/config' && method === 'GET') {
          // 前端据此决定用人机验证组件还是算术题
          return json({
            ok: true,
            turnstile: !!env.TURNSTILE_SECRET,
            turnstileSiteKey: env.TURNSTILE_SITE_KEY || '',
            suffixes: ALLOWED_SUFFIXES,
            mailReady: !!env.RESEND_API_KEY,
          });
        }

        if (path === '/api/captcha' && method === 'GET') {
          if (env.TURNSTILE_SECRET) {
            return json({ ok: true, mode: 'turnstile' });
          }
          const c = await issueCaptcha(env);
          return json({ ok: true, mode: 'math', ...c });
        }

        if (path === '/api/email-check' && method === 'POST') {
          const b = await readJson(request);
          return json(emailHint(b.email));
        }

        if (path === '/api/send-code' && method === 'POST') {
          return await handleSendCode(env, request, ip);
        }
        if (path === '/api/register' && method === 'POST') {
          return await handleRegister(env, request, ip);
        }
        if (path === '/api/login' && method === 'POST') {
          return await handleLogin(env, request, ip);
        }
        // 新设备登录第二步：凭票据 + 邮件验证码
        if (path === '/api/login/verify' && method === 'POST') {
          return await handleDeviceVerify(env, request);
        }
        // 维护期间：工作人员凭访问密钥进入预览模式
        if (path === '/api/maintenance/unlock' && method === 'POST') {
          return await handleMaintUnlock(env, request);
        }

        // 找回密码：恢复代码 / 邮箱验证码
        if (path === '/api/recover/code' && method === 'POST') {
          return await handleRecoverByCode(env, request);
        }
        if (path === '/api/recover/email/request' && method === 'POST') {
          return await handleRecoverByEmailRequest(env, request, ip);
        }
        if (path === '/api/recover/email/confirm' && method === 'POST') {
          return await handleRecoverByEmailConfirm(env, request);
        }
        // 提交工单：不需要登录（被封禁的人就是靠这里联系管理员）
        if (path === '/api/ticket' && method === 'POST') {
          return await handleTicketSubmit(env, request, ip);
        }

        // 聊天室（Durable Object + WebSocket）
        // 界面移植自 Syntrx888/ChatterBox，但后端改写成 Workers 原生 WebSocket：
        // Workers 没有 Node 运行时，Socket.IO 跑不了。
        // 聊天只对已登录用户开放 —— 身份直接用站内的 session。
        if (path === '/api/chat/socket' && method === 'GET') {
          return await handleChatSocket(env, request);
        }
        if (path === '/api/chat' && method === 'POST') {
          return await handleChatSend(env, request, ip);
        }
        if (path === '/api/chat' && method === 'GET') {
          return await handleChatList(env, request);
        }
        if (path === '/api/chat/revoke' && method === 'POST') {
          return await handleChatRevoke(env, request);
        }
        if (path === '/api/admin/chat/clear' && method === 'POST') {
          return await handleChatClear(env, request);
        }

        // 剩余更新清单
        if (path === '/api/updates' && method === 'GET') {
          return await handleUpdates(env, request);
        }
        if (path === '/api/updates' && method === 'POST') {
          return await handleUpdateAdd(env, request);
        }
        if (path === '/api/updates/decide' && method === 'POST') {
          return await handleUpdateDecide(env, request);
        }
        if (path === '/api/updates/delete' && method === 'POST') {
          return await handleUpdateDelete(env, request);
        }
        if (path === '/api/updates/clear' && method === 'POST') {
          return await handleUpdateClear(env, request);
        }
        if (path === '/api/logout' && method === 'POST') {
          return await handleLogout(env, request);
        }
        if (path === '/api/me' && method === 'GET') {
          const s = await getSession(env, request);
          if (!s) {
            return json({ ok: true, loggedIn: false, account: accountStatus(null) });
          }
          const u = await sessionUser(env, s);
          return json({
            ok: true,
            loggedIn: true,
            user: {
              // 用户名 / 邮箱都以实时记录为准：会话里存的是登录那一刻的快照，
              // 用户改过邮箱或用户名后，快照就过期了。
              username: (u && u.username) || s.username,
              email: (u && u.email) || "",
              // 只回给本人；控制台里显示，方便抄下来保存
              recoveryCode: (u && u.recoveryCode) || "",
              isAdmin: !!(u && isAdminRole(roleOf(u))),
              verified: !!(u && u.verified),
              isTrial: !!(u && u.isTrial),
              // 权限层级：super=主管理员，sub=副管理员，user=普通用户
              role: roleOf(u),
              isSuper: roleOf(u) === 'super',
              // 能否自助注销：由服务端判定，前端只用来决定是否显示按钮
              canDelete: !!(u && !u.isAdmin && !u.isTrial && u.email),
              // 能否在控制台自助修改用户名 / 密码（都需要邮箱验证码）
              canChangeUsername: !!(u && roleOf(u) !== 'super' && u.email && !banState(u, Date.now()).banned),
              canChangePassword: !!(u && u.email && !banState(u, Date.now()).banned),
              // 没有邮箱的账户可以「添加邮箱」来激活自己
              canAddEmail: !!(u && !u.email && !banState(u, Date.now()).banned),
              // 已有邮箱的账户可以「更改邮箱」（先验旧、再验新）
              canChangeEmail: !!(u && u.email && !banState(u, Date.now()).banned),
              // 二次验证开关（默认开）。关闭后新设备登录不再要求验证码
              twofa: twofaEnabled(await getPref(env, (u && u.username) || s.username)),
              // 控制台「所在地区」：决定登录后进中文站还是英文站；没选过是 null
              region: await (async () => {
                const p = await getPref(env, (u && u.username) || s.username);
                return p && langOfRegion(p.region) ? String(p.region).toUpperCase() : null;
              })(),
            },
            // 可选地区表（控制台渲染下拉用，前端不用硬编码）
            regions: SITE_REGIONS.map((r) => ({ id: r.id, name: r.name, nameEn: r.nameEn, lang: r.lang })),
            account: accountStatus(u),
          });
        }
        // 状态栏轻量接口：只返回状态，不含任何用户隐私
        if (path === '/api/status' && method === 'GET') {
          const s = await getSession(env, request);
          const u = s ? await sessionUser(env, s) : null;
          const devTouched = !deviceIdOf(request);
          const acc = accountStatus(u);
          // 关掉二次验证的账户：状态栏额外给一个感叹号 + 风险提示。
          // 判定在服务端，前端只管把标志显示出来。
          // 只在状态确实是「账户正常」时标记 —— 试用倒计时、封禁、到期这些文案
          // 不能被风险提示顶掉。
          if (u && acc.state === 'active') {
            const pref = await getPref(env, u.username);
            if (!twofaEnabled(pref)) {
              acc.twofaOff = true;
              acc.riskLabel = '该账户有被劫持的风险';
              acc.riskLabelEn = 'This account is at risk of being hijacked';
            }
          }
          return json({
            ok: true,
            loggedIn: !!s,
            username: u ? u.username : s ? s.username : null,
            isAdmin: !!(u && isAdminRole(roleOf(u))),
            account: acc,
            // 账户偏好（亮/暗色 + 所在地区）：换设备登录时前端据此询问是否套用。
            // 只给已登录用户，且只回传主题名 / 地区代码，不含任何其它信息。
            prefTheme: await (async () => {
              const un = u ? u.username : s ? s.username : null;
              if (!un) return null;
              const p = await getPref(env, un);
              return p && ['light','dark','android'].includes(p.theme) ? p.theme : null;
            })(),
            // 账户保存的界面语言（zh / zh_hant / en / null）。
            // 它和地区是两件事：地区决定「你属于哪」，语言决定「你想看哪种文字」。
            prefLang: await (async () => {
              const un = u ? u.username : s ? s.username : null;
              if (!un) return null;
              const p = await getPref(env, un);
              return p && SITE_LANGS.indexOf(p.lang) >= 0 ? p.lang : null;
            })(),
            // 所在地区（CN / HK / MO / TW / US / OTHER / null）：登录后据此决定进哪个语种站
            prefRegion: await (async () => {
              const un = u ? u.username : s ? s.username : null;
              if (!un) return null;
              const p = await getPref(env, un);
              return p && langOfRegion(p.region) ? String(p.region).toUpperCase() : null;
            })(),
            // 账户警告：只有登录用户才有；没看过的警告前端会弹一次
            warning: u ? await warningState(env, u.username) : null,
            // 维护时段：所有页面据此决定是否弹出「正在维护服务」。
            // 持有工作人员通行证的人：维护照实下发（导航页的 Offline 灯要靠它），
            // 但加 unlocked: true —— 弹窗看到它就不弹。
            maintenance: await (async () => {
              const mm = await getMaintenance(env);
              const st = maintenanceState(mm, Date.now());
              if (st.active && (await maintUnlocked(env, request, mm))) {
                return Object.assign({}, st, { unlocked: true });
              }
              return st;
            })(),
          }, 200, devTouched ? { 'Set-Cookie': deviceCookie(randomHex(16)) } : undefined);
        }
        // 线路自检：把 Cloudflare 眼里「你是谁」原样回给调用者自己，
        // 用来确认某个 VPN 线路到底落在哪个 ASN / 运营商上。
        if (path === '/api/netcheck' && method === 'GET') {
          const hit = await detectProxy(request, env);
          const cf = request.cf || {};
          const extra = await getProxyRules(env);
          const asn = Number(cf.asn) || 0;
          const org = String(cf.asOrganization || '');
          let verdict = hit.detected ? 'proxy' : 'clean';
          let hint;
          if (hit.detected) {
            hint = '这条线路已被判定为代理（命中方式：' + hit.via + '），注册/登录会被封号。';
          } else if (asn === 13335) {
            hint = '这是 Cloudflare WARP 出口，目前默认放行。若要一并封禁，开启 VPN_BLOCK_CF_WARP。';
          } else {
            hint = '这条线路目前没有被判定为代理。请把下面 asn 与 org 两行原样发给管理员，'
              + '即可把它加进名单（无需重新部署）。';
          }
          if (verdict === 'clean') await noteSeenLine(env, asn, org);
          return json({
            ok: true,
            ip: request.headers.get('CF-Connecting-IP') || '',
            asn,
            org,
            country: cf.country || null,
            region: cf.region || null,
            city: cf.city || null,
            colo: cf.colo || null,
            httpProtocol: cf.httpProtocol || null,
            tlsVersion: cf.tlsVersion || null,
            vpnBlockEnabled: vpnBlockOn(env),
            verdict,
            via: hit.detected ? hit.via : null,
            hint,
            rules: {
              staticAsns: PROXY_ASNS.size,
              kvAsns: [...extra.asns],
              kvKeywords: extra.keywords,
              kvAllowAsns: [...extra.allow],
            },
          });
        }

        // 管理员：查看 / 追加 VPN 规则（不用重新部署就能加线路）
        if (path === '/api/admin/vpn-rules' && (method === 'GET' || method === 'POST')) {
          const guard = await requireAdmin(env, request);
          if (guard.error) return guard.error;
          const cur = (await env.USERS.get('vpn:rules', 'json')) || { asns: [], keywords: [] };
          if (method === 'GET') {
            const seen = (await env.USERS.get('vpn:seen', 'json')) || {};
            const seenList = Object.values(seen)
              .sort((a, b) => (b.lastAt || 0) - (a.lastAt || 0))
              .slice(0, 50);
            // 地址栏直接加规则：?addAsn=14061&keyword=xxx&allowAsn=4134
            const q = url.searchParams;
            const hasParam = ['addAsn', 'keyword', 'allowAsn', 'removeAsn'].some((k) => q.has(k));
            if (hasParam) {
              const asns0 = new Set((cur.asns || []).map(Number).filter((n) => n > 0));
              const kws0 = new Set((cur.keywords || []).map((k) => String(k).trim().toLowerCase()).filter(Boolean));
              const allow0 = new Set((cur.allowAsns || []).map(Number).filter((n) => n > 0));
              if (q.has('addAsn')) {
                const n = Number(q.get('addAsn'));
                if (!Number.isFinite(n) || n <= 0) return json({ ok: false, message: 'addAsn 不合法' }, 400);
                asns0.add(n);
              }
              if (q.has('removeAsn')) asns0.delete(Number(q.get('removeAsn')));
              if (q.has('allowAsn')) {
                const n = Number(q.get('allowAsn'));
                if (!Number.isFinite(n) || n <= 0) return json({ ok: false, message: 'allowAsn 不合法' }, 400);
                allow0.add(n);
              }
              if (q.has('keyword')) {
                const t = String(q.get('keyword')).trim().toLowerCase();
                if (t.length < 3) return json({ ok: false, message: 'keyword 至少 3 个字符' }, 400);
                kws0.add(t);
              }
              const saved = { asns: [...asns0], keywords: [...kws0], allowAsns: [...allow0], at: Date.now(), by: guard.session.username };
              await env.USERS.put('vpn:rules', JSON.stringify(saved));
              return json({ ok: true, saved: true, rules: { asns: saved.asns, keywords: saved.keywords, allowAsns: saved.allowAsns }, seen: seenList });
            }
            return json({ ok: true, rules: { asns: cur.asns || [], keywords: cur.keywords || [], allowAsns: cur.allowAsns || [] }, seen: seenList });
          }
          const body = await readJson(request);
          const asns = new Set((cur.asns || []).map(Number).filter((n) => n > 0));
          const kws = new Set((cur.keywords || []).map((k) => String(k).trim().toLowerCase()).filter(Boolean));
          const allow = new Set((cur.allowAsns || []).map(Number).filter((n) => n > 0));
          if (body.asn !== undefined) {
            const n = Number(body.asn);
            if (!Number.isFinite(n) || n <= 0 || n > 4294967295) {
              return json({ ok: false, message: 'asn 不合法' }, 400);
            }
            asns.add(n);
          }
          if (body.keyword !== undefined) {
            const t = String(body.keyword).trim().toLowerCase();
            if (t.length < 3 || t.length > 40) return json({ ok: false, message: 'keyword 需 3-40 字符' }, 400);
            kws.add(t);
          }
          if (body.allowAsn !== undefined) {
            const n = Number(body.allowAsn);
            if (!Number.isFinite(n) || n <= 0) return json({ ok: false, message: 'allowAsn 不合法' }, 400);
            allow.add(n);
          }
          if (body.removeAllowAsn !== undefined) allow.delete(Number(body.removeAllowAsn));
          if (body.removeAsn !== undefined) asns.delete(Number(body.removeAsn));
          if (body.removeKeyword !== undefined) kws.delete(String(body.removeKeyword).trim().toLowerCase());
          const next = { asns: [...asns], keywords: [...kws], allowAsns: [...allow], at: Date.now(), by: guard.session.username };
          await env.USERS.put('vpn:rules', JSON.stringify(next));
          return json({ ok: true, rules: { asns: next.asns, keywords: next.keywords, allowAsns: next.allowAsns } });
        }

        // 账户偏好：读写当前登录用户的主题偏好 / 所在地区
        if (path === '/api/pref' && method === 'GET') {
          const s = await getSession(env, request);
          if (!s) return json({ ok: false, error: '未登录' }, 401);
          const p = await getPref(env, s.username);
          return json({
            ok: true,
            pref: {
              theme: p && ['light','dark','android'].includes(p.theme) ? p.theme : null,
              region: p && langOfRegion(p.region) ? String(p.region).toUpperCase() : null,
              at: (p && p.at) || null,
            },
            // 可选地区表由服务端下发，前端不用再抄一份
            regions: SITE_REGIONS.map((r) => ({ id: r.id, name: r.name, nameEn: r.nameEn, lang: r.lang })),
          });
        }
        if (path === '/api/pref' && method === 'POST') {
          const s = await getSession(env, request);
          if (!s) return json({ ok: false, error: '未登录' }, 401);
          let body = {};
          try { body = await request.json(); } catch (e) { body = {}; }
          const cur = (await getPref(env, s.username)) || {};
          const patch = {};

          // 主题（可选）：只认三套主题
          if (body && body.theme !== undefined) {
            const theme = String(body.theme || '');
            if (theme !== 'light' && theme !== 'dark' && theme !== 'android') {
              return json({ ok: false, error: 'theme 只能是 light、dark 或 android' }, 400);
            }
            patch.theme = theme;
          }

          // 语言（可选）：和地区分开存。地区决定「你属于哪」，语言决定「你想看哪种文字」，
          // 换语言不该改地区（用户明确要求过这一点）。
          if (body && body.lang !== undefined) {
            const lang = String(body.lang || '');
            if (SITE_LANGS.indexOf(lang) < 0) {
              return json({ ok: false, error: 'lang 只能是 zh、zh_hant 或 en' }, 400);
            }
            patch.lang = lang;
          }

          // 所在地区（可选）：只认 SITE_REGIONS 里的地区，决定进中文站还是英文站。
          // 传空字符串 = 清除地区，回到「按本机语种 / 选择页」的默认行为。
          let clearedRegion = false;
          if (body && body.region !== undefined) {
            const raw = String(body.region || '').trim();
            if (!raw) {
              patch.region = null;
              clearedRegion = true;
            } else {
              const region = raw.toUpperCase();
              if (!langOfRegion(region)) {
                return json(
                  { ok: false, error: 'region 只能是 ' + SITE_REGIONS.map((r) => r.id).join(' 或 ') + '，或留空以清除' },
                  400
                );
              }
              patch.region = region;
            }
          }

          if (!Object.keys(patch).length) {
            return json({ ok: false, error: '没有要保存的偏好' }, 400);
          }

          // 和已存的一样就不写 KV：省写入次数，也避免无意义的更新时间
          const same = Object.keys(patch).every((k) => cur[k] === patch[k]);
          const p = same ? cur : await putPref(env, s.username, patch);

          // 存地区时顺手写一条语种 Cookie：本机立刻生效，不必等下次按地区判断。
          // 清除地区时不写，让本机继续用已有的语种 Cookie。
          const headers = {};
          if (patch.region) {
            headers['Set-Cookie'] = langCookieHeader(langOfRegion(p.region));
          } else if (patch.lang) {
            headers['Set-Cookie'] = langCookieHeader(patch.lang);
          }
          // 只有这次真的动了地区，才回 site —— 改主题不该顺手把人跳走
          const regionTouched = patch.region !== undefined;
          const siteLang = regionTouched ? langOfRegion(p.region) : null;
          return json(
            {
              ok: true,
              pref: {
                theme: ['light','dark','android'].includes(p.theme) ? p.theme : null,
                lang: SITE_LANGS.indexOf(p.lang) >= 0 ? p.lang : null,
                region: langOfRegion(p.region) ? String(p.region).toUpperCase() : null,
                at: p.at || Date.now(),
              },
              // 该地区对应的站点目录，前端据此决定要不要跳；没动地区就是 null
              site: siteLang ? (LANG_SITE[siteLang] || null) : null,
              regionCleared: clearedRegion,
            },
            200,
            headers
          );
        }
        // 二次验证（2FA）开关：关掉后，新设备登录只验密码，不再发验证码 / 要密钥
        if (path === '/api/account/2fa' && method === 'POST') {
          const s = await getSession(env, request);
          if (!s) return json({ ok: false, message: '请先登录' }, 401);
          const u = await sessionUser(env, s);
          if (!u) return json({ ok: false, message: '账户不存在' }, 404);
          let body = {};
          try { body = await request.json(); } catch (e) { body = {}; }
          if (typeof body.enabled !== 'boolean') {
            return json({ ok: false, message: 'enabled 必须是 true 或 false' }, 400);
          }
          const p = await putPref(env, u.username, { twofa: body.enabled });
          return json({
            ok: true,
            twofa: twofaEnabled(p),
            message: body.enabled ? '二次验证已开启' : '二次验证已关闭',
          });
        }

        if (path === '/api/downloads' && method === 'GET') {
          return await handleDownloads(env, request);
        }
        // 站内文件直接下载（仍需登录）
        if (path === '/api/novel/download' && method === 'GET') {
          return await handleNovelDownload(env, request);
        }
        if (path === '/api/admin/novel' && method === 'POST') {
          return await handleAdminUploadNovel(env, request);
        }

        // 自助注销：第一步验密码并发邮件，第二步凭确认码真正删除
        if (path === '/api/account/delete/request' && method === 'POST') {
          return await handleDeleteRequest(env, request);
        }
        if (path === '/api/account/delete/confirm' && method === 'POST') {
          return await handleDeleteConfirm(env, request);
        }

        // 修改用户名 / 密码：同样是「先发邮件确认码，再二次确认」
        if (path === '/api/account/change/request' && method === 'POST') {
          return await handleChangeRequest(env, request);
        }
        if (path === '/api/account/change/confirm' && method === 'POST') {
          return await handleChangeConfirm(env, request);
        }

        // 邮箱：添加（激活账户）/ 更改（先验旧邮箱，再验新邮箱）
        if (path === '/api/account/email/request' && method === 'POST') {
          return await handleEmailRequest(env, request);
        }
        if (path === '/api/account/email/confirm' && method === 'POST') {
          return await handleEmailConfirm(env, request);
        }

        // 邮箱：删除现有邮箱（先向当前邮箱发码，验证码通过才解绑）
        if (path === '/api/account/email/delete/request' && method === 'POST') {
          return await handleEmailDeleteRequest(env, request);
        }
        if (path === '/api/account/email/delete/confirm' && method === 'POST') {
          return await handleEmailDeleteConfirm(env, request);
        }

        // 管理员控制台
        if (path === '/api/admin/users' && method === 'GET') {
          return await handleAdminUsers(env, request);
        }
        if (path === '/api/admin/activate' && method === 'POST') {
          return await handleAdminActivate(env, request);
        }
        if (path === '/api/admin/extend' && method === 'POST') {
          return await handleAdminExtend(env, request);
        }
        if (path === '/api/admin/notices/read' && method === 'POST') {
          return await handleAdminNoticesRead(env, request);
        }
        // 工单：管理员查看 / 标记已读 / 删除
        if (path === '/api/admin/tickets' && method === 'GET') {
          return await handleAdminTickets(env, request);
        }
        if (path === '/api/admin/tickets/read' && method === 'POST') {
          return await handleAdminTicketsRead(env, request);
        }
        if (path === '/api/admin/tickets/delete' && method === 'POST') {
          return await handleAdminTicketsDelete(env, request);
        }
        if (path === '/api/admin/tickets/reply' && method === 'POST') {
          return await handleAdminTicketReply(env, request);
        }

        // 通知板块：公开公告 + 我的通知/我的工单 + 用户回复工单
        // 地区自检：能看到当前请求被识别成哪个国家、会进哪个语种、有没有被拦
        // 地区自检：现在不再按 IP 决定语种，这里报的是「账户地区 / 本机语种」的结果
        if (path === '/api/region' && method === 'GET') {
          const country = String((request.cf && request.cf.country) || '').toUpperCase();
          const bypassed = regionBypassed(request, country);
          // 准入：开关关闭时谁都能进；开着时才按白名单判断
          const allowed = !REGION_GATE_ENABLED || country === 'CN' || country === 'US' || bypassed;
          // 语种：账户地区 → 本机 Cookie → null（会看到选择页）
          const lang = await resolveSiteLang(request, env);
          const s = await getSession(env, request);
          const pref = s ? await getPref(env, s.username) : null;
          return json({
            ok: true,
            country: country || null,
            gateEnabled: REGION_GATE_ENABLED,
            allowed,
            bypassed,
            // 这些是「进哪个语种站」的依据，和 IP 无关
            accountRegion: pref && langOfRegion(pref.region) ? String(pref.region).toUpperCase() : null,
            cookieLang: pickLang(request),
            // 站点语种：zh / zh_hant / en
            lang: lang || 'en',
            defaultSite: LANG_SITE[lang || 'en'],
            // 提示页（地区准入开着且被拦时）会用的语言，和站点语种是两件事
            noticeLang: regionLang(country),
            regions: SITE_REGIONS.map((r) => ({ id: r.id, name: r.name, nameEn: r.nameEn, lang: r.lang })),
          });
        }
        if (path === '/api/notices' && method === 'GET') {
          return await handleNotices(env, request);
        }
        if (path === '/api/my/notifications' && method === 'GET') {
          return await handleMyNotifications(env, request);
        }
        if (path === '/api/ticket/reply' && method === 'POST') {
          return await handleTicketReply(env, request);
        }
        if (path === '/api/admin/notices' && method === 'POST') {
          return await handleAdminNoticePost(env, request);
        }
        if (path === '/api/admin/notices/delete' && method === 'POST') {
          return await handleAdminNoticeDelete(env, request);
        }
        if (path === '/api/admin/notices/translate' && method === 'POST') {
          return await handleAdminNoticesTranslate(env, request);
        }
        if (path === '/api/admin/maintenance' && method === 'POST') {
          return await handleAdminMaintenance(env, request);
        }
        if (path === '/api/admin/ban' && method === 'POST') {
          return await handleAdminBan(env, request);
        }
        // 同 IP 注册开关：读 / 写
        if (path === '/api/admin/signup-policy' && method === 'GET') {
          return await handleAdminSignupPolicyGet(env, request);
        }
        if (path === '/api/admin/signup-policy' && method === 'POST') {
          return await handleAdminSignupPolicySet(env, request);
        }
        if (path === '/api/admin/role' && method === 'POST') {
          return await handleAdminRole(env, request);
        }
        // 账户警告：管理员手填内容发给某个账户；被警告的人确认「我知道了」后不再弹
        if (path === '/api/admin/warn' && method === 'POST') {
          return await handleAdminWarn(env, request);
        }
        if (path === '/api/warnings/seen' && method === 'POST') {
          return await handleWarningsSeen(env, request);
        }

        return json({ ok: false, message: '接口不存在' }, 404);
      } catch (e) {
        // 异常详情只进日志，**不回给客户端** ——
        // String(e) 里常带 KV 键名、绑定名这类内部结构，
        // 对外只给一个不痛不痒的提示。
        try { console.error('[api]', request.url, e && e.stack ? e.stack : e); } catch { /* 忽略 */ }
        return json({ ok: false, message: '服务器内部错误' }, 500);
      }
    }

    // 非 API：先处理语种与地区跳转，再原样交给静态资源
    if (method === 'GET' || method === 'HEAD') {
      if (isPagePath(path)) {
        const allow = handleRegionAllow(request, url);
        if (allow) return allow;
        const switched = handleLangSwitch(request, url);
        if (switched) return switched;
        // 地区准入：开关在 REGION_GATE_ENABLED，当前关闭（提示页保留备用）
        const gated = handleRegionGate(request, url);
        if (gated) return gated;
        // 中文站聊天室已下架：/zh_cn/chat 返回地域限制页（英文站不受影响）
        const zhChat = handleZhChatGate(request, url);
        if (zhChat) return zhChat;
        // 旧地址 / 根路径：按账户地区 → 本机语种 → 中英选择页 的顺序决定去向
        const moved = await handleLegacyRedirect(request, url, env);
        if (moved) return moved;
      }
    }

    if (env.ASSETS) {
      const assetRes = await env.ASSETS.fetch(request);
      // 不存在的页面 → 换成站点自己的 404 界面，而不是静态资源默认的「未找到」。
      // 只处理页面；js / css / 图片这些静态资源 404 保持原样，免得前端拿到一段 HTML。
      if (
        assetRes.status === 404 &&
        (method === 'GET' || method === 'HEAD') &&
        isPagePath(path)
      ) {
        return notFoundResponse(request, path);
      }
      return assetRes;
    }
    return new Response('Not Found', { status: 404 });
}

export default {
  async fetch(request, env) {
    const res = await handleRequest(request, env);
    return await localizeResponse(res, request);
  },
};

/* ============================================================================
 * 聊天室 Durable Object
 * ----------------------------------------------------------------------------
 * 界面与交互移植自 Syntrx888/ChatterBox（Vue3 + Socket.IO + SQLite），
 * 但后端不能照搬：Cloudflare Workers 没有 Node 运行时，Socket.IO 的协议跑不了，
 * 所以这里改用 Workers 原生 WebSocket + Durable Object。
 *
 * Durable Object 为什么合适：它是「单线程强一致」的，正好当聊天室的唯一真相源 ——
 * 消息广播、在线人数、撤回消息都在同一个实例里算，不会出现两个连接同时读到
 * 不同状态的问题。
 *
 * 消息本体存在 KV（env.USERS），DO 只负责「谁在线」「怎么广播」：
 *   · 新连接进来 → 从 KV 拉历史消息给他
 *   · 有人发消息 → 写 KV，再广播给所有连接
 *   · 管理员撤回 → 删 KV，再广播删除事件
 *
 * ⚠️ 三条容易踩的坑，踩了就是「服务器内部错误」：
 *
 *   1) WebSocket 必须用 **ctx.acceptWebSocket()** 注册，**不能**自己 new 一个存进 Map。
 *      注册之后要用 **ctx.getWebSockets()** 取回来 —— 自己存的对象在 DO 实例
 *      被回收重建后就是死的，广播会静默失效。
 *
 *   2) 身份要存在 **serializeAttachment()** 里，不能只存在内存里。
 *      DO 会休眠，醒来时构造函数会重跑，只有 attachment 能把身份带回来。
 *
 *   3) webSocketMessage 的 message 是 **string | ArrayBuffer**（正文在 message.data
 *      或直接就是字符串），直接 JSON.parse(message) 会抛异常。
 *
 * 鉴权：连接建立时由 Worker 校验 session，通过后把用户名放进**请求头**
 *       （X-Chat-Name 等）交给 DO —— 不用 query，query 会进访问日志。
 *       DO 只认 Worker 传来的连接，客户端自己声明的身份一律不信。
 * ============================================================================ */


/** 单条消息最大字数 */
const TEXT_MAX = 500;
/** 昵称最大字数 */
const NAME_MAX = 24;
/** 同一账户两次发言的最小间隔（毫秒） */
const COOLDOWN_MS = 1500;
/** 同一 IP 每分钟最多发多少条 */
const IP_PER_MIN = 20;
/** 内存里保留的历史消息条数 */
const HISTORY_MAX = 100;

/** 从 KV 读历史消息（倒序存的，取回来要反一下） */
async function listHistory(env) {
  const all = await env.USERS.list({ prefix: 'chat:', limit: 300 });
  const out = [];
  for (const k of all.keys) {
    // ⚠️ 'chat:' 前缀下不只有消息键，还有 chatcd:（冷却）、chatip:（IP 限流）、
    //    chat:online:（在线标记）—— 它们的值是**字符串**不是 JSON 对象。
    //    get(...,'json') 解析字符串会直接抛异常，必须一个个 try 住。
    let rec = null;
    try {
      rec = await env.USERS.get(k.name, 'json');
    } catch {
      continue;   // 不是 JSON，跳过
    }
    if (rec && typeof rec === 'object' && rec.text) {
      out.push({
        id: k.name.slice('chat:'.length),
        at: Number(rec.at) || 0,
        name: String(rec.name || ''),
        text: String(rec.text || ''),
        admin: !!rec.admin,
        account: rec.account || '',
      });
    }
  }
  out.sort((a, b) => (a.at > b.at ? 1 : a.at < b.at ? -1 : 0));
  return out.slice(-HISTORY_MAX);
}

export class ChatRoom extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env);
    this.env = env;

    // DO 从休眠里醒来时，构造函数会重跑 —— 这时候要把还活着的连接捡回来。
    // 官方示例就是这么做的：不恢复的话，醒来后广播就发不出去了。
    for (const ws of this.ctx.getWebSockets()) {
      const att = ws.deserializeAttachment();
      if (att && att.name) {
        // 身份存在 attachment 里，醒来后依然能读到
        ws.serializeAttachment(att);
      }
    }
  }

  /**
   * 取出当前所有在线连接。
   * 只能从 ctx.getWebSockets() 拿 —— 自己存的对象不可靠。
   */
  sockets() {
    return this.ctx.getWebSockets();
  }

  /** 从 WebSocket 的 tags 里读出身份（tags 是注册时写进去的） */
  identityOf(ws) {
    const tags = ws.deserializeAttachment ? ws.deserializeAttachment() : null;
    if (tags && typeof tags === 'object') return tags;
    return { name: '', account: '', admin: false };
  }

  /** WebSocket 升级请求：Worker 已经验过 session，这里直接接管 */
  async fetch(request) {
    if (request.headers.get('Upgrade') !== 'websocket') {
      return new Response('Expected WebSocket', { status: 426 });
    }

    // 身份由 Worker 校验后放进**请求头**传过来（不是 query —— query 会进日志）
    const name = String(request.headers.get('X-Chat-Name') || '').slice(0, NAME_MAX);
    const account = String(request.headers.get('X-Chat-Account') || '').slice(0, 64);
    const isAdmin = request.headers.get('X-Chat-Admin') === '1';

    if (!name) {
      return new Response('Unauthorized', { status: 401 });
    }

    const pair = new WebSocketPair();
    const client = pair[0];
    const server = pair[1];

    // ⚠️ 必须走 ctx.acceptWebSocket，并且把身份存进 attachment：
    // 这样即使 DO 实例被回收重建，webSocketMessage/webSocketClose 回调
    // 也能拿到正确的身份，不靠内存里的 Map。
    this.ctx.acceptWebSocket(server);
    server.serializeAttachment({ name, account, admin: isAdmin });

    // 新人进来：先把历史消息发给他，再广播「有人上线」
    try {
      const history = await listHistory(this.env);
      server.send(JSON.stringify({ type: 'history', messages: history }));
    } catch {
      server.send(JSON.stringify({ type: 'history', messages: [] }));
    }
    this.broadcastOnline();

    return new Response(null, { status: 101, webSocket: client });
  }

  /** 发给所有连接 */
  broadcast(payload) {
    const data = JSON.stringify(payload);
    for (const ws of this.sockets()) {
      try {
        // 关到一半的 socket send 会抛（readyState 不是 OPEN），跳过它
        if (ws.readyState !== undefined && ws.readyState !== 1) continue;
        ws.send(data);
      } catch {
        /* 连接已经没了，close 回调会清理 */
      }
    }
  }

  /** 当前在线的人（同名只算一个） */
  memberNames() {
    const names = [];
    for (const ws of this.sockets()) {
      const info = this.identityOf(ws);
      if (info.name && names.indexOf(info.name) === -1) names.push(info.name);
    }
    return names;
  }

  /** 广播在线状态：人数 + 名单（Chatterbox 的成员列表就是这么来的） */
  broadcastOnline() {
    this.broadcast({
      type: 'online',
      online: this.sockets().length,
      members: this.memberNames(),
    });
  }

  /** 有人发消息（Worker 校验完身份后调 DO 的内部接口） */
  async post(payload) {
    const text = String(payload.text || '').trim();
    if (!text) return { ok: false, message: '消息不能为空' };
    if (Array.from(text).length > TEXT_MAX) {
      return { ok: false, message: '消息太长了，最多 ' + TEXT_MAX + ' 个字' };
    }

    const account = String(payload.account || '');
    const who = account ? 'u:' + account.toLowerCase() : 'd:' + String(payload.device || 'anon');

    // 同一人 1.5 秒一条。
    // 冷却时间存在 KV 里而不是内存里 —— DO 会休眠，内存里的计数醒来就没了，
    // 那样就能靠「等 DO 睡着」绕过限流。
    const now = Date.now();
    const cdKey = 'chatcd:' + who;
    try {
      const last = Number(await this.env.USERS.get(cdKey)) || 0;
      if (now - last < COOLDOWN_MS) {
        return { ok: false, message: '发得太快了，缓一缓再发' };
      }
      await this.env.USERS.put(cdKey, String(now), { expirationTtl: 60 });
    } catch {
      /* 读不到就不拦 */
    }

    // 同一个 IP 每分钟 20 条
    const ip = String(payload.ip || '');
    if (ip) {
      const ipKey = 'chatip:' + ip + ':' + Math.floor(now / 60000);
      try {
        const n = Number(await this.env.USERS.get(ipKey)) || 0;
        if (n >= IP_PER_MIN) {
          return { ok: false, message: '发送过于频繁，请稍后再试' };
        }
        await this.env.USERS.put(ipKey, String(n + 1), { expirationTtl: 120 });
      } catch {
        /* 读不到就不拦 */
      }
    }

    // 时间戳严格递增：同一毫秒连发两条也能保证顺序稳定
    const all = await listHistory(this.env);
    const lastAt = all.reduce((mx, m) => Math.max(mx, Number(m.at) || 0), 0);
    const at = Math.max(now, lastAt + 1);
    const id = String(at).padStart(15, '0') + '-' + Math.random().toString(16).slice(2, 8);

    const rec = { at, name: String(payload.name || ''), text, who };
    if (account) rec.account = account;
    if (payload.admin) rec.admin = true;

    try {
      await this.env.USERS.put('chat:' + id, JSON.stringify(rec));
    } catch {
      return { ok: false, message: '消息没能保存，请稍后再试' };
    }

    // 冷却已经写进 KV 了，这里不用再记内存

    // 只留最近 300 条
    const keep = [id].concat(all.map((m) => m.id));
    for (const old of keep.slice(300)) {
      try {
        await this.env.USERS.delete('chat:' + old);
      } catch {
        /* 忽略 */
      }
    }

    this.broadcast({
      type: 'message',
      message: {
        id,
        at,
        name: rec.name,
        text,
        admin: !!rec.admin,
        account: rec.account || '',
      },
    });

    return { ok: true, id, at };
  }

  /** 管理员撤回某条消息 */
  async revoke(payload) {
    const id = String(payload.id || '');
    if (!id) return { ok: false, message: '参数不正确' };
    try {
      await this.env.USERS.delete('chat:' + id);
    } catch {
      /* 忽略 */
    }
    this.broadcast({ type: 'deleted', id });
    return { ok: true };
  }

  /** 管理员清空整个聊天室 */
  async clear() {
    const all = await listHistory(this.env);
    let n = 0;
    for (const m of all) {
      try {
        await this.env.USERS.delete('chat:' + m.id);
        n++;
      } catch {
        /* 忽略 */
      }
    }
    this.broadcast({ type: 'cleared' });
    return { ok: true, message: '已清空 ' + n + ' 条消息', deleted: n };
  }

  /** 当前在线人数 */
  async stats() {
    return { ok: true, online: this.sockets().length };
  }

  /**
   * WebSocket 生命周期回调。
   *
   * 只有用 ctx.acceptWebSocket() 注册的连接才会触发这三个回调。
   * message 是 MessageEvent，正文在 message.data 里 —— 直接 JSON.parse(message)
   * 会抛「服务器内部错误」。
   *
   * 这里**不处理任何业务消息**：发送走 HTTP 接口（带 session Cookie），
   * 便于做鉴权与限流。客户端发来的东西一律忽略。
   */
  webSocketMessage(ws, message) {
    // 心跳由客户端自己处理，这里不需要回应
  }

  webSocketClose(ws, code, reason) {
    this.broadcastOnline();
  }

  webSocketError(ws, error) {
    this.broadcastOnline();
  }
}
