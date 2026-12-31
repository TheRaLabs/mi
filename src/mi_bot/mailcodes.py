"""Whether a mail reads like a sign-in code, a password reset, a sign-in link or a link that confirms
an address (docs/sdlc/mail/spec.md E5). Whoever reads those can take over the accounts behind them.

It is a net, and it has holes. It goes by words in seven languages, and by what such mails look
like: a short code near words about signing in, or a link beside words that say what it does. A mail
in another language, or one that only shows a picture, gets through. tests/mail_examples.txt has the
mails it was tuned on and those it was measured with.
"""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Iterable

from mi_bot import mailtext

SHORT = 1500  # characters: a mail that brings a code says little else


# **Nothing here is without an end.** A `*` or a `+` in the middle of a rule makes one long word cost its
# length squared, and anybody can send one. So a word's ending is `\w{0,15}`, and a gap has a number.


def _any(*parts: str) -> str:
    return "(?:" + "|".join(parts) + ")"


def _near(one: str, other: str, gap: int) -> str:
    """Both, in either order, with at most `gap` characters between them."""
    return rf"{one}[\s\S]{{0,{gap}}}?{other}|{other}[\s\S]{{0,{gap}}}?{one}"


# ------------------------------------------------------------------ what a code looks like

# 482913, 731 204, 9 0 4 4 1 7, K7QF-92XM, G-482913. Not a time, a price, a date or part of a longer number
_CODE = re.compile(
    r"(?<![A-Za-z0-9/=#$€£+-])(?<!\d[ .,:])"
    r"(?:(?!(?:19|20)\d\d\b)\d{4,8}|\d{2,4}[ -]\d{2,4}(?:[ -]\d{2,4})?|(?:\d ){3,7}\d"
    r"|(?=[A-Z0-9-]*\d)(?=[A-Z0-9-]*[A-Z])[A-Z0-9]{3,4}-[A-Z0-9]{3,4}|[A-Z]{3}-[A-Z]{3}|[A-Z]-\d{4,8})"
    r"(?![A-Za-z0-9:/%€$£-])(?! \d)(?![.,]\d)"
)

# K7QF92 or 2048: right beside its name it is a code, and elsewhere a number of a part, or a year
_LOOSE = re.compile(
    r"(?<![A-Za-z0-9/=#$€£+.@-])(?:(?=[A-Za-z]*\d)(?=\d*[A-Za-z])[A-Za-z0-9]{4,12}|(?:19|20)\d\d)(?![A-Za-z0-9:/%€$£@-])(?![.,]\d)"
)

# Words that name such a code. Beside one of these, a number is the code
_NAMED = _any(
    r"\b(?:verification|security|authenticat\w{1,15}|log-?in|sign-?in|one-?time|single-?use|2fa|two-factor|temporary|confirmation"
    r"|recovery|backup)(?: (?:log-?in|sign-?in|access|security|verification))? (?:pass-?)?(?:code|word|pin|phrase)s?\b",
    r"\botp\b|\b(?:sms-?|push-?|m)?tan\b", r"\bcode to (?:sign|log|verify|continue|confirm)",
    r"\b(?:bestatigungs|sicherheits|verifizierungs|authentifizierungs|anmelde|einmal|login)-?(?:code|pin|tan|kennwort|passwort)",
    r"\bcode (?:de |d')(?:verification|securite|connexion|confirmation|authentification|validation)",
    r"\b(?:code|mot de passe) a usage unique",
    r"\bcodigo de (?:verificacion|seguridad|confirmacion|autenticacion|inicio de sesion)",
    r"\b(?:clave|codigo|contrasena) de un solo uso",
    r"\bcodigo de (?:verificacao|seguranca|confirmacao|autenticacao|login)",
    r"\b(?:codigo|senha|palavra-passe) de (?:utilizacao unica|uso unico)",
    "验证码|驗證碼|动态码|動態碼|动态密码|動態密碼|校验码|一次性(?:密码|密碼|代码)|安全[码碼]",
    "(?:認証|セキュリティ|ログイン|ワンタイム)(?:用)?(?:コード|パスワード|番号)|確認コード",
    # a few words of other languages, which nobody has measured
    r"\bcodice (?:di (?:verifica|sicurezza|accesso|conferma)|monouso)|\bpassword monouso",
    r"\b(?:verificatie|beveiligings|inlog|bevestigings)-?(?:code|pin)|\beenmalige? (?:code|wachtwoord|pincode)",
    r"\bkod (?:weryfikacyjny|bezpieczenstwa|logowania|jednorazowy)|\bhas[lł]o jednorazowe",
    r"인증 ?(?:코드|번호)|확인 ?코드|보안 ?코드|일회용 ?비밀번호",
    r"\bкод (?:подтверждения|безопасности|проверки|для входа)|\bпроверочны. код|\bодноразовы. (?:код|пароль)",
    r"\b(?:dogrulama|guvenlik|onay|giris) kodu|\btek kullan[iı]ml[iı]k",
)  # fmt: skip

# Words about signing in, or saying yes to a payment
_SIGNING = _any(
    r"\b(?:log|sign)(?:ging|ing)?[ -]?(?:in|on|up)\b", r"\bverify (?:it|that)\b", r"\btwo-(?:factor|step)",
    r"\banmeld\w{0,15}|\banzumelden|\beinlogg\w{0,15}|\beinzuloggen|\bzwei-faktor",
    r"\bconnexion|\bconnecter|\bauthentif\w{0,15}|\bdeux facteurs",
    r"\binici\w{1,15} (?:de )?sesion|\bacceder a (?:tu|su) cuenta|\bautentica\w{0,15}|\bdos pasos",
    r"\biniciar sessao|\blogin\b|\bpara entrar|\bdois fatores",
    "登[录錄入]|[两兩]步", "ログイン|サインイン|[二2]段階",
    r"\b(?:approve|authori[sz]e)\b|\bfreigeb\w{0,15}|\bfreizugeben|\b(?:approuver|autoriser|identifier)\b|\b(?:aprobar|autorizar|aprovar|identificar)\b"
    "|支付|承認",
    r"\b(?:verify|confirm) (?:that )?it'?s you\b|\bdass (?:sie es sind|du es bist)\b|\bque c'est (?:bien )?vous\b"
    r"|\bque (?:eres tu|es usted|e voce)\b|本人確認|[验驗][证證](?:您的)?身份",
)  # fmt: skip
_ENTER = _any(
    r"\b(?:enter|type|use|input)\b", r"\b(?:gib|geben sie|mit dem)\b", r"\b(?:saisi\w{0,15}|entrez|utilisez)\b",
    r"\b(?:introdu\w{0,15}|usa|use|ingres\w{0,15}|escrib\w{0,15})\b", r"\b(?:digite|insira|introduza)\b", "[输輸]入|入力",
)  # fmt: skip
_CODE_WORD = r"(?:code|\bpin\b|codigo|kod\b|codice|код|码|碼|コード)"

# What else has a code: a parcel, a discount, a trip, a meeting, a door
_OTHER = _any(
    r"\b(?:pick-?up|locker|parcel|tracking|discount|coupon|promo|voucher|checkout|gift card|redeem|booking|"
    r"reservation|flight|boarding|meeting|webinar|door|gate|alarm|invoice|order number|zip)\b",
    r"abhol|packstation|\bpaket|rabatt|gutschein|buchung|besprechung|turcode|rechnung|bestell",
    r"\bcolis|retrait|reduction|\bsoldes|reunion|\bporte\b|facture|commande",
    r"recogida|paquete|descuento|\breserva|\bcodigo del portal\b|factura|pedido",
    r"retirada|encomenda|desconto|reuniao|portao|fatura",
    "取件|快[递遞]|包裹|[优優]惠|[订訂][单單]|会议|會議|[门門]|[发發]票",
    "受取|荷物|クーポン|割引|予約|会議|ミーティング|玄関|請求|注文",
)  # fmt: skip

# ------------------------------------------------------------- what a link says that it does

_RESET = [
    # a password that is reset, forgotten, new or changed
    _near(r"\bpass ?(?:word|code|phrase)s?\b",
          r"\b(?:re-?set\w{0,15}|recover\w{0,15}|cho(?:os|s)\w{0,15}|creat\w{0,15}|set(?:ting)?(?: up)?|chang\w{0,15}|forg[eo]t\w{0,15}|updat\w{0,15})\b", 40),
    _near(r"\b(?:passwort|kennwort)\w{0,15}",
          r"\b(?:zuruck\w{0,15}|vergess\w{0,15}|ander\w{0,15}|festleg\w{0,15}|legen|vergeb\w{0,15}|erstell\w{0,15}|wahl\w{0,15})\b", 40),
    _near(r"\bmots? de passe\b", r"\b(?:re?initialis\w{0,15}|oubli\w{0,15}|chang\w{0,15}|modifi\w{0,15}|defini\w{0,15}|choisi\w{0,15}|cree[rz])\b", 40),
    _near(r"\b(?:contrasena|clave)s?\b", r"\b(?:restablec\w{0,15}|olvid\w{0,15}|cambi\w{0,15}|cre(?:a|ar|e)|ele?[gi]\w{0,15}|elig\w{0,15}|elij\w{0,15}|recuper\w{0,15})\b", 40),
    _near(r"\b(?:senha|palavra-?passe)s?\b",
          r"\b(?:redefin\w{0,15}|esquec\w{0,15}|alter\w{0,15}|mud\w{0,15}|cri(?:e|ar)|escolh\w{0,15}|recuper\w{0,15}|defin\w{0,15}|repor)\b", 40),
    _near("密[码碼]", "(?:重[置设設]|忘[记記]|修改|更改|[变變]更|[设設][置定]|找回)", 8),
    _near("パスワード", "(?:再設定|再発行|リセット|忘れ|変更|初期化|設定)", 12),
    r"\bnew password\b(?! (?:polic|rule|require))", r"\bneues? (?:passwort|kennwort)\b", r"\bnouveau mot de passe\b",
    r"\bnueva (?:contrasena|clave)\b", r"\bnova (?:senha|palavra-?passe)\b", "新(?:的)?密[码碼](?![规規])", "新しいパスワードを",
    _near(r"\bpassword\b", r"\b(?:reimpost\w{0,15}|dimentic\w{0,15}|cambi\w{0,15}|nuova password)\b", 40),
    _near(r"\bwachtwoord\b", r"\b(?:herstel\w{0,15}|vergeten|opnieuw|wijzig\w{0,15}|nieuw wachtwoord)\b", 40),
    _near(r"\bhas[lł]\w{0,15}", r"\b(?:z?resetu\w{0,15}|zmien\w{0,15}|zapomnia\w{0,15}|ustaw\w{0,15}|nowe has[lł]o)\b", 40),
    _near("비밀번호", "(?:재설정|변경|잊|초기화)", 12), _near(r"\bпарол\w{0,15}", r"\b(?:сброс\w{0,15}|восстанов\w{0,15}|забыл\w{0,15}|измен\w{0,15}|смен\w{0,15})", 40),
    _near(r"\bsifre\w{0,15}", r"\b(?:s[iı]f[iı]rla\w{0,15}|unut\w{0,15}|degistir\w{0,15}|yeni sifre)", 40),
    # an account that is got back
    _near(r"\baccount\b", r"\b(?:recover\w{0,15}|unlock\w{0,15}|restor\w{0,15}|regain\w{0,15}|back in(?:to)?)\b", 40),
    _near("konto", "(?:wiederherstell|entsperr)", 40), r"kontowiederherstell",
    _near(r"\bcompte\b", r"\b(?:recuper\w{0,15}|debloqu\w{0,15}|restaur\w{0,15})\b", 40),
    _near(r"\bcuenta\b", r"\b(?:recuper\w{0,15}|desbloque\w{0,15}|restaur\w{0,15})\b", 40),
    _near(r"\bconta\b", r"\b(?:recuper\w{0,15}|desbloque\w{0,15}|restaur\w{0,15})\b", 40),
    _near("[账帳賬][户戶号號]", "(?:找回|恢[复復]|解[锁鎖])", 8),
    _near("アカウント", "(?:復元|復旧|回復|ロック解除)", 10),
]  # fmt: skip

# not "log in to see your invoice", which wants a password as ever
_THEN = r"(?! (?:to|and) (?:view|see|check|download|read|pay|manage|open)\b)"
_SIGN_IN = [
    r"\b(?:magic|sign-?in|log-?in|login|one-?time|access) link", r"\blink to (?:securely )?(?:sign|log) ?in",
    rf"\b(?:click|tap|press|use|follow|button|link)\b[\s\S]{{0,60}}?\bto (?:securely )?(?:sign|log) ?in\b{_THEN}",
    r"\bwithout (?:a |your )?password|\bno password|\bpasswordless",
    _near(r"\b(?:approve|confirm|authori[sz]e|allow|verify)\b", r"\b(?:sign-?in|log-?in|login|device|phone|computer)\b", 20),
    r"\b(?:click|tap|link|button)\b[\s\S]{0,40}?\b(?:access|continue to) your account",
    _near(r"\b(?:allow|approve|authori[sz]e|unblock)\b", r"\b(?:sign-?in|log-?in|login)\b", 60),
    r"\baccept [\w ]{0,15}invit\w{0,15}[\s\S]{0,40}?\b(?:creat\w{0,15}|set up|join) [\w ]{0,8}account",
    _near(r"\bgerat\b", r"\b(?:freigeb\w{0,15}|frei\b)", 60),
    r"\b(?:anmelde|login|einmal|zugangs)-?link", r"\bohne passwort|\bpasswort brauch\w{1,15} \w{1,15} nicht",
    r"\b(?:klick|tipp|link|button)\w{0,15}[\s\S]{0,60}?(?:anzumelden|einzuloggen|\bzum (?:anmelden|einloggen))",
    _near(r"\bbestatig\w{0,15}", r"\b(?:anmeldung|login|gerat)\b(?! (?:zum|zur|fur))", 30),
    r"\blien (?:magique|de connexion|d'acces)", r"\bsans mot de passe",
    r"\b(?:cliqu|appuy|lien|bouton)\w{0,15}[\s\S]{0,60}?\bpour (?:vous )?connecter",
    _near(r"\b(?:approuv|confirm|autoris)\w{0,15}", r"\b(?:connexion|appareil)\b", 60),
    r"\benlace (?:magico|de acceso|de inicio de sesion)", r"\bsin contrasena",
    r"\b(?:clic|puls|enlace|boton)\w{0,15}[\s\S]{0,60}?\bpara (?:iniciar sesion|acceder|entrar)\b",
    _near(r"\b(?:aprueb|aprob|confirm|autoriz)\w{0,15}", r"\b(?:inicio de sesion|acceso|dispositivo)\b", 60),
    r"\blink (?:magico|de acesso|de login)", r"\bsem (?:senha|palavra-?passe)",
    r"\b(?:cliqu|toqu|carregu|link|botao|ligacao)\w{0,15}[\s\S]{0,60}?\bpara (?:entrar|acessar|aceder|iniciar sessao|fazer login)\b",
    _near(r"\b(?:aprov|confirm|autoriz)\w{0,15}", r"\b(?:login|acesso|dispositivo|inicio de sessao)\b", 60),
    "登[录錄入][链鏈連连][接結结]", "免密|[无無]需密[码碼]", _near("(?:点[击此]|點[擊此]|[链鏈連]|按[钮鈕])", "登[录錄入]", 20),
    _near("(?:确认|確認|批准|授[权權])", "登[录錄入]", 6),
    "(?:ログイン|サインイン)用?の?(?:リンク|url)", "パスワードは?不要",
    _near("(?:リンク|url|ボタン|クリック|タップ)", "(?:ログイン|サインイン)", 30),
    "(?:ログイン|サインイン)[^。]{0,10}(?:承認|許可)",
    # the address or the account to sign in with
    r"\b(?:sign-?in|log-?in|login) (?:e-?mail|address)|\badresse de connexion|\banmeldeadresse|\bcorreo de acceso|\be-?mail de (?:login|acesso)",
    r"\baccount (?:has been |was )?(?:created |set up )?for you\b", r"\bfirst-time setup",
    r"\b(?:is|was) (?:it|this|that) (?:really )?you\b|\b(?:waren sie|warst du) das\b|\bc'etait (?:bien )?vous|\b(?:has sido|fuiste) tu\b|\bfoi voce|ご本人",
    r"\blink (?:di accesso|do logowania)|\bper accedere al tuo account|\binloglink|\bom in te loggen|\baby sie zalogowac",
    r"로그인 ?링크|\bссылк\w{1,15} для входа|\bчтобы воити|\bgiris baglant[iı]s[iı]",
]  # fmt: skip

_CONFIRM = [
    # what is still to be done, and not what is done: "your subscription is confirmed"
    _near(r"\b(?:confirm|verify|verifying|validate|activate|complete|finish)\b",
          r"\b(?:e-?mail|(?:your|this) address|account|registration|sign-?up|subscription)\b", 30),
    r"\baddress (?:is yours|belongs to you)",
    _near(r"\b(?:bestatig|verifizier|aktivier)(?:e|en|ung|st)\b|\babschliess\w{0,15}",
          r"\b(?:e-?mail|konto|registrierung|newsletter|account|adresse)\w{0,15}", 30),
    _near(r"\b(?:(?:confirm|verifi|activ|valid|finalis|termin)(?:ez|er|ation)|verification)\b",
          r"\b(?:e-?mail|courriel|compte|inscription|abonnement|votre adresse)\b", 30),
    _near(r"\b(?:confirm(?:a|e|ar|en)|verific(?:a|ar)|verifique|verificacion|activ(?:a|e|ar)|valid(?:a|e|ar)|complet(?:a|e|ar)|finali(?:za|ce|zar))\b",
          r"\b(?:correo|e-?mail|cuenta|registro|suscripcion)\b", 30),
    _near(r"\b(?:confirm(?:a|e|ar)|verific(?:a|ar)|verifique|verificacao|ativ(?:e|ar)|valid(?:e|ar)|conclu(?:a|ir)|finaliz(?:e|ar))\b",
          r"\b(?:e-?mail|correio|conta|cadastro|registo|registro|inscricao|assinatura)\b", 30),
    _near("(?:[验驗][证證]|[确確][认認]|激活|[启啟]用|完成)",
          "(?:[邮郵]箱|[电電]子[邮郵]件|[账帳賬][户戶号號]|注[册冊]|[註注]冊|[订訂][阅閱])", 10),
    _near("(?:確認|認証|有効|完了)", "(?:メールアドレス|メール認証|アカウント|会員登録|本登録|仮登録|購読)", 12),
    "本登録",
    _near(r"\b(?:conferma|confermare|verifica|verificare|attiva|attivare)\b", r"\b(?:e-?mail|account|indirizzo|registrazione|iscrizione)\b", 30),
    _near(r"\b(?:bevestig|bevestigen|verifieer|activeer|activeren)\b", r"\b(?:e-?mail\w{0,15}|account|registratie|inschrijving|aanmelding)\b", 30),
    _near(r"\b(?:potwierdz|zweryfikuj|aktywuj)\b", r"\b(?:e-?mail|konto|adres|rejestracj\w{0,15})\b", 30),
    _near("(?:확인|인증|활성화)", "(?:이메일|계정|가입)", 12), _near(r"\b(?:подтверд|активир)\w{0,15}", r"\b(?:почт|e-?mail|аккаунт|учетн|регистрац)\w{0,15}", 30),
    _near(r"\b(?:dogrula|onayla|etkinlestir)\w{0,15}", r"\b(?:e-?posta|hesap|hesab|kay[iı]t)\w{0,15}", 30),
]  # fmt: skip

# An address that says what it does. These words are English in every language's mails
_ADDRESS = re.compile(
    r"re-?set[-_/]?(?:your[-_]?)?pass|pass(?:word|wd)?[-_/]?(?:re-?set|recover|forgot)|forgot[-_/]?pass|magic[-_]?(?:link|login)"
    r"|(?:verify|confirm|activate|validate)[-_/]?(?:e?-?mail|account|address|registration|signup|user)"
    r"|(?:e?mail|account)[-_/]?(?:verif|confirm|activat)|account[-_/]?recover|recover[-_/]?account"
    r"|action=(?:rp|resetpass|verify|confirm)|one-?time-?login|passwordless",
    re.I,
)
# "If you didn't ask for this, ignore it": what is said beside a code or a link that opens something
_UNASKED = _any(
    r"\b(?:didn't|did not|haven't)\b[^.\n]{0,60}[?,.;]?[^.\n]{0,30}\b(?:ignore|nothing to worry|no action)",
    r"\bnicht\b[^.\n]{0,60}\bignorier|\bpas\b[^.\n]{0,60}\bignore[zr]", r"\bno\b[^.\n]{0,60}\bignor[ae]\b|\bnao\b[^.\n]{0,60}\bignore\b",
    "非本人操作|不是(?:您|你)?本人", "(?:心当たり|身に覚え)の?ない",
)  # fmt: skip
_URL = re.compile(r"https?://[^\s<>\"']+", re.I)

# "We never ask for your password", "don't share this code": in any mail, and no sign of a code
_WARNING = re.compile(_any(
    r"\b(?:never|not|don't|won't|nobody)\b.{0,50}\b(?:ask|shar|giv|tell|send|reveal)",
    r"\b(?:nie|niemals|nicht|kein\w{0,15})\b.{0,50}\b(?:frag|weiter|mitteil|nenn)", r"\bg[ei]b\w{0,15}.{0,50}\b(?:nie|niemals|nicht|niemand\w{0,15})\b",
    r"\b(?:jamais|ne)\b.{0,50}\b(?:demand|communiqu|partag|donn)", r"\b(?:nunca|no)\b.{0,50}\b(?:ped|compart|revel|facilit)",
    r"\b(?:nunca|nao)\b.{0,50}\b(?:ped|compartilh|partilh|revel)", "(?:勿|不要|不[会會]).{0,20}(?:透露|[泄洩]露|告[诉訴]|索[要取]|提供)",
    "(?:尋ね|聞き|教え|伝え).{0,15}(?:ありません|ません|ないで)",
))  # fmt: skip
_LEAVE = re.compile(
    "unsubscribe|abmelden|abbestellen|desabonner|desinscri|darse de baja|descadastr|退[订訂]|配信停止"
)
_SENTENCE = re.compile(r"[^.!?。\n]*[.!?。\n]?")

_named, _unasked = re.compile(_NAMED), re.compile(_UNASKED)
_named_near = re.compile(_near(_NAMED, "\0", 160))  # \0 stands where the code was
_IS = r"[^\S\n]*(?:(?:is|lautet|est|es|e|vom)\b)?[^\S\n]*[:=]?\s*"
_named_beside = re.compile(  # \x02 stands where a _LOOSE one was
    rf"(?:{_NAMED}|\bcode to (?:sign|log) ?in\b){_IS}\x02|\x02[^\S\n]*(?:is|ist|est|es|e)[^\S\n]*(?:\w{{1,9}}[^\S\n]+){{0,2}}(?:{_NAMED})"
)
_entered = re.compile(_near(_ENTER, "\0", 60))
_signing_near = re.compile(_near(_SIGNING, "\0", 120))
_alone = re.compile(r"^[ \t]*\0[ \t.]*$", re.M)
_word_alone = re.compile(r"^[ \t]*[\w-]{4,40}[ \t]*$", re.M)  # a code in letters, or in words
_signing, _code_word, _other = map(re.compile, (_SIGNING, _CODE_WORD, _OTHER))
_FORGOT = re.compile(
    r"\b(?:forg[eo]t|vergess|oubli|olvid|esquec|dimentic)\w{0,15}[^?]{0,60}\?|忘"
)  # a footer's question
_resets = [re.compile(rule) for rule in _RESET]
_by_link = [re.compile(rule) for rule in (*_RESET, *_SIGN_IN, *_CONFIRM)]


def _plain(text: str) -> str:
    """In one case, one width and without accents, so that a word is written in one way. A kana's
    mark isn't an accent."""
    text = unicodedata.normalize("NFKD", mailtext.calm(text.replace("\u2019", "'"))).casefold()
    text = "".join(c for c in text if not "\u0300" <= c <= "\u036f")
    return re.sub(r"[ \t]+", " ", unicodedata.normalize("NFC", text))


def _after(url: re.Match[str]) -> str:
    """A link, and the sign after it that ends the sentence. (Not with a `$`: a search for the end of a long
    row of dots begins again at each dot.)"""
    return "\1" + url[0][len(url[0].rstrip(".,;:!?)")) :]


def _said(text: str) -> str:
    """`text`, plain, without the warnings and the footers that any mail can have. \0 stands for a
    code and \1 for a link: a warning with one of those stays, and so does a footer with a code."""
    out = []
    for line in _plain(text).split("\n"):
        footer = _LEAVE.search(line)
        for said in _SENTENCE.findall(line):
            if "\0" not in said:
                if "\1" not in said and _WARNING.search(said) or footer and _FORGOT.search(said):
                    continue
                # what comes before may be the button beside it. A new password comes in no footer
                if (leave := _LEAVE.search(said)) and not any(r.search(said) for r in _resets):
                    said = said[: leave.start()]
            out.append(said)
        out.append("\n")
    return "".join(out[:-1])


def gives_access(subject: str, text: str, links: Iterable[str] = ()) -> bool:
    """Whether the mail reads like one that lets its reader into an account. `text` is what a reader
    sees of it, `links` where its links go, for HTML that shows only their words."""
    # a wide comma between two numbers isn't one inside a number, which NFKC would make of it
    whole = re.sub("[\0\1\2\ufdfa\ufdfb]", " ", f"{subject}\n{text}").replace("\uff0c", ", ")
    whole = unicodedata.normalize("NFKC", mailtext.calm(whole))
    links = [*links, *_URL.findall(whole)]
    if any(_ADDRESS.search(link) for link in links):
        return True
    said = _plain(_CODE.sub("\0", whole))
    if (links or "\0" in said) and _unasked.search(said):
        return True
    # the sign after an address ends the sentence, and isn't a part of it
    marked = _said(_CODE.sub("\0", _URL.sub(_after, whole)))
    if links and _by_what_it_says(marked, bool("\1" not in marked)):
        return True
    if _named_beside.search(_plain(_LOOSE.sub("\2", _URL.sub(" ", whole)))):
        return True
    if "\0" not in marked:
        return len(marked) < SHORT and bool(
            _named.search(marked) and _word_alone.search(marked, len(subject))
        )
    if _named_near.search(marked):
        return True
    if len(marked) > SHORT or _other.search(marked):
        return False
    if _entered.search(marked) and _signing_near.search(marked):
        return True
    return bool(_alone.search(marked) and (_signing.search(marked) or _code_word.search(marked)))


def _by_what_it_says(marked: str, everywhere: bool) -> bool:
    """A link beside words that say it does one of these things. What somebody quotes is read by
    itself: their answer may have a link of its own. `everywhere`: the links are HTML's."""
    quoted = [line[:1] == ">" for line in marked.split("\n")]
    parts = [marked]
    if any(quoted):
        lines = marked.split("\n")
        parts = ["\n".join(x for x, q in zip(lines, quoted, strict=True) if q is side)
                 for side in (False, True)]  # fmt: skip
    return any(
        rule.search(part) for part in parts if everywhere or "\1" in part for rule in _by_link
    )
