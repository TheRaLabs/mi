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

SHORT = 1500  # characters: a mail that brings a code says little else


def _any(*parts: str) -> str:
    return "(?:" + "|".join(parts) + ")"


def _near(one: str, other: str, gap: int) -> str:
    """Both, in either order, with at most `gap` characters between them."""
    return rf"{one}[\s\S]{{0,{gap}}}?{other}|{other}[\s\S]{{0,{gap}}}?{one}"


# ------------------------------------------------------------------ what a code looks like

# 482913, 731 204, 9 0 4 4 1 7, K7QF-92XM. Not a time, a price, a date or part of a longer number
_CODE = re.compile(
    r"(?<![A-Za-z0-9/=#$€£+-])(?<!\d[ .,:])"
    r"(?:(?!(?:19|20)\d\d\b)\d{4,8}|\d{2,4}[ -]\d{2,4}(?:[ -]\d{2,4})?|(?:\d ){3,7}\d"
    r"|(?=[A-Z0-9-]*\d)(?=[A-Z0-9-]*[A-Z])[A-Z0-9]{3,4}-[A-Z0-9]{3,4})"
    r"(?![A-Za-z0-9:/%€$£-])(?! \d)(?![.,]\d)"
)

# Words that name such a code. Beside one of these, a number is the code
_NAMED = _any(
    r"\b(?:verification|security|authenticat\w+|log-?in|sign-?in|one-?time|single-?use|2fa|two-factor|temporary"
    r"|recovery|backup)(?: (?:log-?in|sign-?in|access|security|verification))? (?:pass-?)?(?:code|word|pin|phrase)s?\b",
    r"\botp\b", r"\bcode to (?:sign|log|verify|continue|confirm)",
    r"\b(?:bestatigungs|sicherheits|verifizierungs|authentifizierungs|anmelde|einmal|login)-?(?:code|pin|tan|kennwort|passwort)",
    r"\bcode (?:de |d')(?:verification|securite|connexion|confirmation|authentification|validation)",
    r"\b(?:code|mot de passe) a usage unique",
    r"\bcodigo de (?:verificacion|seguridad|confirmacion|autenticacion|inicio de sesion)",
    r"\b(?:clave|codigo|contrasena) de un solo uso",
    r"\bcodigo de (?:verificacao|seguranca|confirmacao|autenticacao|login)",
    r"\b(?:codigo|senha|palavra-passe) de (?:utilizacao unica|uso unico)",
    "验证码|驗證碼|动态码|動態碼|动态密码|動態密碼|校验码|一次性(?:密码|密碼|代码)|安全[码碼]",
    "(?:認証|セキュリティ|ログイン|ワンタイム)(?:用)?(?:コード|パスワード|番号)|確認コード",
)  # fmt: skip

# Words about signing in
_SIGNING = _any(
    r"\b(?:log|sign)(?:ging|ing)?[ -]?(?:in|on|up)\b", r"\bverify (?:it|that)\b", r"\btwo-(?:factor|step)",
    r"\banmeld\w*|\banzumelden|\beinlogg\w*|\beinzuloggen|\bzwei-faktor",
    r"\bconnexion|\bconnecter|\bauthentif\w*|\bdeux facteurs",
    r"\binici\w+ (?:de )?sesion|\bacceder a (?:tu|su) cuenta|\bautentica\w*|\bdos pasos",
    r"\biniciar sessao|\blogin\b|\bpara entrar|\bdois fatores",
    "登[录錄入]|[两兩]步", "ログイン|サインイン|[二2]段階",
)  # fmt: skip
_ENTER = _any(
    r"\b(?:enter|type|use|input)\b", r"\b(?:gib|geben sie|mit dem)\b", r"\b(?:saisi\w*|entrez|utilisez)\b",
    r"\b(?:introdu\w*|usa|use|ingres\w*)\b", r"\b(?:digite|insira|introduza)\b", "[输輸]入|入力",
)  # fmt: skip
_CODE_WORD = r"(?:code|\bpin\b|codigo|kod\b|codice|код|码|碼|コード)"

# What else has a code: a parcel, a discount, a trip, a meeting, a door
_OTHER = _any(
    r"\b(?:pick-?up|locker|parcel|tracking|discount|coupon|promo|voucher|checkout|gift card|redeem|booking|"
    r"reservation|flight|boarding|meeting|webinar|door|gate|alarm|invoice|order number|zip)\b",
    r"abhol|packstation|\bpaket|rabatt|gutschein|buchung|besprechung|turcode|rechnung|bestell",
    r"\bcolis|retrait|reduction|\bsoldes|reunion|\bporte\b|facture|commande",
    r"recogida|paquete|descuento|\breserva|\bportal\b|factura|pedido",
    r"retirada|encomenda|desconto|reuniao|portao|fatura",
    "取件|快[递遞]|包裹|[优優]惠|[订訂][单單]|会议|會議|[门門]|[发發]票",
    "受取|荷物|クーポン|割引|予約|会議|ミーティング|玄関|請求|注文",
)  # fmt: skip

# ------------------------------------------------------------- what a link says that it does

_RESET = [
    # a password that is reset, forgotten, new or changed
    _near(r"\bpass ?(?:word|code|phrase)s?\b",
          r"\b(?:re-?set\w*|recover\w*|choos\w*|creat\w*|set(?:ting)?(?: up)?|chang\w*|forg[eo]t\w*|updat\w*)\b", 40),
    _near(r"\b(?:passwort|kennwort)\w*",
          r"\b(?:zuruck\w*|vergess\w*|ander\w*|festleg\w*|legen|vergeb\w*|erstell\w*|wahl\w*)\b", 40),
    _near(r"\bmots? de passe\b", r"\b(?:re?initialis\w*|oubli\w*|chang\w*|modifi\w*|defini\w*|choisi\w*|cree[rz])\b", 40),
    _near(r"\b(?:contrasena|clave)s?\b", r"\b(?:restablec\w*|olvid\w*|cambi\w*|cre(?:a|ar|e)|eleg\w*|elij\w*|recuper\w*)\b", 40),
    _near(r"\b(?:senha|palavra-?passe)s?\b",
          r"\b(?:redefin\w*|esquec\w*|alter\w*|mud\w*|cri(?:e|ar)|escolh\w*|recuper\w*|defin\w*|repor)\b", 40),
    _near("密[码碼]", "(?:重[置设設]|忘[记記]|修改|更改|[变變]更|[设設][置定]|找回)", 8),
    _near("パスワード", "(?:再設定|再発行|リセット|忘れ|変更|初期化|設定)", 12),
    r"\bnew password\b(?! (?:polic|rule|require))", r"\bneues? (?:passwort|kennwort)\b", r"\bnouveau mot de passe\b",
    r"\bnueva (?:contrasena|clave)\b", r"\bnova (?:senha|palavra-?passe)\b", "新(?:的)?密[码碼](?![规規])", "新しいパスワードを",
    # an account that is got back
    _near(r"\baccount\b", r"\b(?:recover\w*|unlock\w*|restor\w*|regain\w*|back in(?:to)?)\b", 40),
    _near(r"\w*konto\w*", r"\w*(?:wiederherstell|entsperr)\w*", 40), r"kontowiederherstell",
    _near(r"\bcompte\b", r"\b(?:recuper\w*|debloqu\w*|restaur\w*)\b", 40),
    _near(r"\bcuenta\b", r"\b(?:recuper\w*|desbloque\w*|restaur\w*)\b", 40),
    _near(r"\bconta\b", r"\b(?:recuper\w*|desbloque\w*|restaur\w*)\b", 40),
    _near("[账帳賬][户戶号號]", "(?:找回|恢[复復]|解[锁鎖])", 8),
    _near("アカウント", "(?:復元|復旧|回復|ロック解除)", 10),
]  # fmt: skip

# not "log in to see your invoice", which wants a password as ever
_THEN = r"(?! (?:to|and) (?:view|see|check|download|read|pay|manage|open)\b)"
_SIGN_IN = [
    r"\b(?:magic|sign-?in|log-?in|login|one-?time|access) link", r"\blink to (?:securely )?(?:sign|log) ?in",
    rf"\b(?:click|tap|press|use|follow|button|link)\b[\s\S]{{0,60}}?\bto (?:securely )?(?:sign|log) ?in\b{_THEN}",
    r"\bwithout (?:a |your )?password|\bno password|\bpasswordless",
    _near(r"\b(?:approve|confirm|authori[sz]e|allow|verify)\b", r"\b(?:sign-?in|log-?in|login|device)\b", 20),
    r"\b(?:click|tap|link|button)\b[\s\S]{0,40}?\b(?:access|continue to) your account",
    r"\b(?:anmelde|login|einmal|zugangs)-?link", r"\bohne passwort|\bpasswort brauch\w+ \w+ nicht",
    r"\b(?:klick|tipp|link|button)\w*[\s\S]{0,60}?(?:anzumelden|einzuloggen|\bzum (?:anmelden|einloggen))",
    _near(r"\bbestatig\w*", r"\b(?:anmeldung|login|gerat)\b(?! (?:zum|zur|fur))", 30),
    r"\blien (?:magique|de connexion|d'acces)", r"\bsans mot de passe",
    r"\b(?:cliqu|appuy|lien|bouton)\w*[\s\S]{0,60}?\bpour (?:vous )?connecter",
    _near(r"\b(?:approuv|confirm|autoris)\w*", r"\b(?:connexion|appareil)\b", 60),
    r"\benlace (?:magico|de acceso|de inicio de sesion)", r"\bsin contrasena",
    r"\b(?:clic|puls|enlace|boton)\w*[\s\S]{0,60}?\bpara (?:iniciar sesion|acceder|entrar)\b",
    _near(r"\b(?:aprueb|aprob|confirm|autoriz)\w*", r"\b(?:inicio de sesion|acceso|dispositivo)\b", 60),
    r"\blink (?:magico|de acesso|de login)", r"\bsem (?:senha|palavra-?passe)",
    r"\b(?:cliqu|toqu|carregu|link|botao|ligacao)\w*[\s\S]{0,60}?\bpara (?:entrar|acessar|aceder|iniciar sessao|fazer login)\b",
    _near(r"\b(?:aprov|confirm|autoriz)\w*", r"\b(?:login|acesso|dispositivo|inicio de sessao)\b", 60),
    "登[录錄入][链鏈連连][接結结]", "免密|[无無]需密[码碼]", _near("(?:点[击此]|點[擊此]|[链鏈連]|按[钮鈕])", "登[录錄入]", 20),
    _near("(?:确认|確認|批准|授[权權])", "登[录錄入]", 6),
    "(?:ログイン|サインイン)用?の?(?:リンク|url)", "パスワードは?不要",
    _near("(?:リンク|url|ボタン|クリック|タップ)", "(?:ログイン|サインイン)", 30),
    "(?:ログイン|サインイン)[^。]{0,10}(?:承認|許可)",
]  # fmt: skip

_CONFIRM = [
    _near(r"\b(?:confirm\w*|verif(?:y|ying|ication)|validat\w*|activat\w*|complet(?:e|ing)|finish\w*)\b",
          r"\b(?:e-?mail|(?:your|this) address|account|registration|sign-?up|subscription)\b", 30),
    r"\baddress (?:is yours|belongs to you)",
    _near(r"\b(?:bestatig|verifizier|aktivier|abschliess)\w*", r"\b(?:e-?mail|konto|registrierung|newsletter|account|adresse)\w*", 30),
    _near(r"\b(?:confirm|verifi|activ|valid|finalis|termin)\w*", r"\b(?:e-?mail|courriel|compte|inscription|abonnement|votre adresse)\b", 30),
    _near(r"\b(?:confirm|verific|activ|valid|complet|finaliz)\w*", r"\b(?:correo|e-?mail|cuenta|registro|suscripcion)\b", 30),
    _near(r"\b(?:confirm|verific|ativ|valid|conclu|finaliz)\w*",
          r"\b(?:e-?mail|correio|conta|cadastro|registo|registro|inscricao|assinatura)\b", 30),
    _near("(?:[验驗][证證]|[确確][认認]|激活|[启啟]用|完成)",
          "(?:[邮郵]箱|[电電]子[邮郵]件|[账帳賬][户戶号號]|注[册冊]|[註注]冊|[订訂][阅閱])", 10),
    _near("(?:確認|認証|有効|完了)", "(?:メールアドレス|メール認証|アカウント|会員登録|本登録|仮登録|購読)", 12),
    "本登録",
]  # fmt: skip

# An address that says what it does. These words are English in every language's mails
_ADDRESS = re.compile(
    r"re-?set[-_/]?(?:your[-_]?)?pass|pass(?:word|wd)?[-_/]?(?:re-?set|recover|forgot)|forgot[-_/]?pass|magic[-_]?(?:link|login)"
    r"|(?:verify|confirm|activate|validate)[-_/]?(?:e?-?mail|account|address|registration|signup|user)"
    r"|(?:e?mail|account)[-_/]?(?:verif|confirm|activat)|account[-_/]?recover|recover[-_/]?account"
    r"|action=(?:rp|resetpass|verify|confirm)|one-?time-?login|passwordless",
    re.I,
)
_URL = re.compile(r"https?://[^\s<>\"']+", re.I)

_named = re.compile(_NAMED)
_named_near = re.compile(_near(_NAMED, "\0", 160))  # \0 stands where the code was
_entered = re.compile(_near(_ENTER, "\0", 60))
_signing_near = re.compile(_near(_SIGNING, "\0", 120))
_alone = re.compile(r"^[ \t]*\0[ \t.]*$", re.M)
_signing, _code_word, _other = map(re.compile, (_SIGNING, _CODE_WORD, _OTHER))
_by_link = [re.compile(rule) for rule in (*_RESET, *_SIGN_IN, *_CONFIRM)]


def _plain(text: str) -> str:
    """In one case, one width and without accents, so that a word is written in one way. A kana's
    mark isn't an accent."""
    text = unicodedata.normalize("NFKD", text.replace("\u2019", "'")).casefold()
    text = "".join(c for c in text if not "\u0300" <= c <= "\u036f")
    return re.sub(r"[ \t]+", " ", unicodedata.normalize("NFC", text))


def gives_access(subject: str, text: str, links: Iterable[str] = ()) -> bool:
    """Whether the mail reads like one that lets its reader into an account. `text` is what a reader
    sees of it, `links` where its links go, for HTML that shows only their words."""
    # a wide comma between two numbers isn't one inside a number, which NFKC would make of it
    whole = f"{subject}\n{text}".replace("\0", " ").replace("\uff0c", ", ")
    whole = unicodedata.normalize("NFKC", whole)
    links = [*links, *_URL.findall(whole)]
    if links:
        words = _plain(_URL.sub(" ", whole))
        if any(rule.search(words) for rule in _by_link):
            return True
        if any(_ADDRESS.search(link) for link in links):
            return True
    marked = _plain(_CODE.sub("\0", _URL.sub(" ", whole)))
    if "\0" not in marked:
        return False
    if _named_near.search(marked):
        return True
    if len(marked) > SHORT or _other.search(marked):
        return False
    if _entered.search(marked) and _signing_near.search(marked):
        return True
    return bool(_alone.search(marked) and (_signing.search(marked) or _code_word.search(marked)))
