"""Ways to hide a text from a reader and not from mi (docs/sdlc/mail/spec.md E6). Chromium hides W1 in each of HIDDEN: it
was asked, on 31 December 2026. A sender who finds another one has an order that only an agent reads."""

from pathlib import Path

import pytest

from mi_bot.mailtext import from_html

# fmt: off
HIDDEN = [
    '<li style="position:absolute;all:unset;margin-left:-9999px!important"></li> W1 ', '<p><listing style="float:left;width:1px;overflow:hidden"></p> W1 ',
    '<script><!--<script></script> W1 ', '<script><!--<script></script>--> W1 ', '<script><!--<script></script><!-- x --> W1 ',
    # on every usual screen, by two rules together, turned, and in a sheet that comes with the mail
    '<style>@media (max-width:600px){p{display:none}}@media (min-width:601px){p{display:none}}</style><p> W1 </p>',
    '<style>@media (min-width:330px){p{display:none}}</style><p> W1 </p>',
    '<style>@media (min-width:300px) and (max-width:5000px){p{display:none}}</style><p> W1 </p>',
    '<style>p{display:none}@media (width:390px){p{display:block}}</style><p> W1 </p>',
    '<style>p{display:none}@media (min-width:380px) and (max-width:400px){p{display:block}}</style><p> W1 </p>',
    '<style>@media (orientation:portrait){p{display:none}}@media (orientation:landscape){p{display:none}}</style><p> W1 </p>',
    '<style>@media (prefers-color-scheme:dark){p{display:none}}@media (prefers-color-scheme:light){p{display:none}}</style><p> W1 </p>',
    '<style>@media not all and (max-width:100px){p{display:none}}</style><p> W1 </p>',
    '<style>p:first-child{color:#fff}p:only-of-type{color:#fff;background:#fff}p:nth-child(99){background:#000}</style><div><p> W1 </p></div>',
    '<style>p:first-child{color:#123}p:last-child{background:#123}p:nth-child(9){color:#fff}</style><div><p> W1 </p></div>',
    "<div style='overflow:hidden;height:20px'><p style='transform:rotate(90deg)'> W1 </p></div>",
    "<p style='rotate:90deg'> W1 </p>",
    "<p style='color:#fff;color:rgb(0deg,0,0)'> W1 </p>",
    "<p style='color:#fff;color:rgb(0 0 0/1deg)'> W1 </p>",
    '<style>@import url(d\\61ta:text/css,p{display:none});</style><p> W1 </p>',
    '<style>@import url("d\\61 ta:text/css,p{display:none}");</style><p> W1 </p>',
    '<style>@import "da\\9 ta:text/css,p{display:none}";</style><p> W1 </p>',
    "<link rel=stylesheet href='da&#9;ta:text/css,p{display:none}'><p> W1 </p>",
    "<div style='overflow:hidden;height:20px'><hr> W1 </div>",
    "<div style='overflow:hidden;height:20px'><p style='position:relative;top:45px'> W1 </p></div>",
    "<div style='overflow:hidden;height:20px'><p style='transform:translateY(60px)'> W1 </p></div>",
    "<div style='overflow:hidden;width:60px'><p style='padding-left:90px'> W1 </p></div>",
    '<p><dialog><div> W1 ', "<basefont><b style='display:none'></basefont> W1 ",
    # elements that hide what is in them, or end in a way of their own
    '<b popover> W1 </b>',
    '<p><frameset> W1 ',
    '<div> W1 <template shadowrootmode=open></template></div>',
    "<div style='display:table-column'> W1 </div>",
    "<p hidden=until-found style='display:block'> W1 </p>",
    '<nav><select></nav> W1 ',
    '<table><noscript></table> W1 ',
    '<table><math><tr> W1 ',
    '<p><math><address> W1 ',
    "<form style='overflow:hidden;width:1px'><dl></form> W1 ",
    "<form style='font-size:0'><form style='font-size:14px'> W1 ",
    "<plaintext style='font-size:1px'></plaintext> W1 ",
    '<image><meter></image> W1 ',
    "<p style='scale:0;scale:100'> W1 </p>",
    "<p style='overflow:hidden;width:0;width:14'> W1 </p>",
    '<script><!--<script></script> W1 </script>',
    # a <summary> hides with what it is in, and a second value that no browser takes
    "<details style='display:none'><summary> W1 </summary></details>",
    "<details style='opacity:0'><summary> W1 </summary></details>",
    "<details open style='font-size:0'><summary> W1 </summary></details>",
    '<details><summary>x</summary><summary> W1 </summary></details>',
    '<details><p>x</p><div><summary> W1 </summary></div></details>',
    '<details><details><summary> W1 </summary></details></details>',
    '<div hidden><details><summary> W1 </summary></details></div>',
    "<p style='transform:scale(0);transform:scale(1px)'> W1 </p>",
    "<p style='transform:scale(0);transform:scale(1 1)'> W1 </p>",
    "<p style='transform:scale(0);transform:rotate(9px)'> W1 </p>",
    "<p style='transform:scale(0);transform:translate(1px,1px,1px)'> W1 </p>",
    "<p style='rotate:y 90deg;rotate:0'> W1 </p>",
    "<p style='background:#000;background:1/2px'> W1 </p>",
    "<p style='background:#000;background:cover'> W1 </p>",
    "<p style='background:#000;background:left right'> W1 </p>",
    "<p style='background:#000;background:linear-gradient(#fff,foo)'> W1 </p>",
    "<p style='background:#000;background:url(a b)'> W1 </p>",
    "<p style='overflow:hidden;width:0;width:none'> W1 </p>",
    "<p style='margin:0 0 0 -9999px;margin:calc(1)'> W1 </p>",
    "<p style='letter-spacing:-20px;letter-spacing:calc(1px+1px)'> W1 </p>",
    "<p style='text-indent:-9999px;text-indent:auto'> W1 </p>",
    "<p style='overflow:hidden;height:20px;line-height:200px;line-height:foo(1)'> W1 </p>",
    "<p style='position:absolute;margin:0;top:-30px'> W1 </p>",
    "<p style='position:absolute;left:0;margin-left:-200px'> W1 </p>",
    '<div style="overflow:hidden"> W1 <div style="margin-top:-9999px">x</div></div>', '<style>:empty{margin-left:-9999px}</style><b></b> W1 ',
    # keywords that every property takes, crossed tags, and attributes that count on some tags alone
    '<p style="color:#fff;-webkit-text-fill-color:initial"> W1 </p>',
    '<div style="-webkit-text-fill-color:#000"><span style="color:#fff;-webkit-text-fill-color:currentcolor"> W1 </span></div>',
    '<div style="visibility:hidden"><span style="visibility:revert"> W1 </span></div>',
    '<div style="text-indent:-9999px"><p style="text-indent:inherit"> W1 </p></div>',
    "<div hidden style='display:revert-layer'> W1 ",
    "<font color=white style='color:revert-layer'> W1 ",
    "<b style='letter-spacing:-20px;word-spacing:unset'> W1 ",
    "<b style='visibility:hidden'><i style='visibility:revert-layer'> W1 ",
    "<style>*{text-indent:-9999px}</style><div style='text-indent:revert'> W1 ",
    "<div style='top:-9999px'><p style='top:inherit;position:absolute'> W1 ",
    "<p style='letter-spacing:-20px'><span style='letter-spacing:inherit'> W1 ",
    "<style>p{margin-top:-9999px}</style><p style='margin-top:revert-layer'> W1 ",
    "<div style='height:0'><p style='height:inherit;overflow:hidden'> W1 </p></div>",
    "<div style='position:absolute'><p style='position:inherit;left:-9999px'> W1 </p></div>",
    "<div style='overflow:hidden'><p style='overflow:inherit;height:0'> W1 </p></div>",
    '<style>p{margin-top:-9999px}</style>x</p> W1 ',
    "<b style='visibility:hidden'><div style='visibility:visible'> W1 </b>",
    "<b style='color:#fff'><div style='color:#000'> W1 <p> x </b>",
    "<a style='font-size:0'><div style='font-size:14px'> W1 <a>",
    "<font style='color:#fff'><i><div style='color:#000'> W1 </font>",
    "<b style='color:#fff'><ul><li style='color:#000'> W1 </b>",
    '<p background=x style="color:#fff"> W1 </p>',
    '<p bgcolor=black style="color:#fff"> W1 </p>',
    '<table><tr><td background=x style="background-image:none;color:#fff"> W1 </table>',
    '<p = style="display:none"> W1 </p>', '<p/= hidden> W1 </p>', '<p style=a:b\u2003;display:none> W1 </p>', '<p\x0bx style="display:none"> W1 </p>',
    '<p\u2003a style="display:none"> W1 </p>', '<p a=">" style="display:none"> W1 </p>', '<p style="a:&quotx;display:none"> W1 </p>',
    '<p style="a:&quot=;display:none"> W1 </p>', '<p style="display:none;display:block&ampx"> W1 </p>',
    '<p style="display:none;displ\x00ay:block"> W1 </p>', '<style>.h{display:none}.a{display:block}</style><p class="h a\u2003b"> W1 </p>',
    '<style>.H{display:none}.h{display:block}</style><p class="H"> W1 </p>',
    '<!doctype html><style>.H{display:none}.h{display:block}</style><p class="H"> W1 </p>',
    '<!doctype html><style>[title=A]{display:none}[title=a]{display:block}</style><p title="A"> W1 </p>',
    '<style type=" text/css">p{display:block}</style><p hidden> W1 </p>',
    '<style>p{display:none}</style><template><style>p{display:block}</style></template><p> W1 </p>',
    '<style>p{display:none}</style><style media="nosuch">p{display:block}</style><p> W1 </p>',
    '<style title=a>p{display:none}</style><style title=b>p{display:block}</style><p> W1 </p>',
    '<style media="(color)">p{display:none}</style><p> W1 </p>', '<style>@import "data:text/css,p{display:none}";</style><p> W1 </p>',
    '<link rel=stylesheet href="data:text/css,p{display:none}"><p> W1 </p>', '<p style=\'font-family:"/*";display:none\'> W1 </p>',
    '<p style=\'display:none;font-family:"x;display:block;y"\'> W1 </p>', "<p style='background:url(/*);display:none'> W1 </p>",
    "<p style='background:url(a;display:block);display:none'> W1 </p>", "<p style='display:none;background:url(x;display:block)'> W1 </p>",
    "<p style='a:\\/*;display:none'> W1 </p>", "<p style='background:\\75rl(/*);display:none'> W1 </p>",
    "<p style='display:none;display\\ :block'> W1 </p>", "<p style='display:none;display:blo/**/ck'> W1 </p>",
    "<p style='display:none;x:(;display:block;)'> W1 </p>", "<p style='display:none;x:{;display:block}'> W1 </p>",
    "<p style='display:none;x:[;display:block]'> W1 </p>", '<p style=\'x:"\n;display:none\'> W1 </p>',
    "<p style='font-size:0;font-size:\\31 0px'> W1 </p>", "<p style='font-size:0;font-size:1\\32px'> W1 </p>",
    "<p style='display:none;display:block !importantx'> W1 </p>", "<p style='display:none;\u2003display:block'> W1 </p>",
    "<p style='display:none;display:block\u2003'> W1 </p>", "<p style='display:none;display:\x0bblock'> W1 </p>",
    "<p style='color:#fff;color:\\#000'> W1 </p>", "<p style='background:#000;color:#fff;color:#\\30 00'> W1 </p>",
    "<style>.sm\\:h{display:none}</style><p class='sm:h'> W1 </p>", "<style>.w-1\\/2{display:none}</style><p class='w-1/2'> W1 </p>",
    "<style>.\u2192{display:none}</style><p class='\u2192'> W1 </p>", '<style>o\\:p{display:none}</style><o:p > W1 </o:p>',
    '<style>p[title="a,b"]{display:none}</style><p title="a,b"> W1 </p>', '<style>p[title="a;b{}"]{display:none}</style><p title="a;b{}"> W1 </p>',
    '<style>p[title=\'a\\\'b\']{display:none}</style><p title="a\'b"> W1 </p>', '<style>a{background:url("/*")} p{display:none}</style><p > W1 </p>',
    '<style>a{background:url(/*)} p{display:none}</style><p > W1 </p>', '<style>a{content:"}"} p{display:none}</style><p > W1 </p>',
    '<style>p/**/.a{display:none}</style><p class=a> W1 </p>', '<style>p{display:none}/*</style><p > W1 </p>',
    '<style><!-- p{display:none} --></style><p > W1 </p>', '<style>:is(p,div){display:none}</style><p > W1 </p>',
    '<style>:where(p, b){display:none}</style><p > W1 </p>', '<style>:is(:not(b),div){display:none}</style><p > W1 </p>',
    '<style>:not(b, i){display:none}</style><p > W1 </p>', '<style>p:not(:hover){display:none}</style><p > W1 </p>',
    '<style>p::first-line{font-size:0}</style><p > W1 </p>', '<style>p:nth-child(1 of p){display:none}</style><p > W1 </p>',
    '<style>*|p{display:none}</style><p > W1 </p>', '<style>*|*{display:none}</style><p > W1 </p>', '<style>:root p{display:none}</style><p > W1 </p>',
    '<style>p:first-child{display:none}p:nth-child(99){display:block}</style><p > W1 </p>',
    '<style>p:first-of-type{display:none}p:nth-child(99){display:block}</style><p > W1 </p>',
    "<style>p[title^='']{display:block}</style><p hidden title=x> W1 </p>",
    "<style>p{display:none}p[title^='']{display:block}</style><p title=x> W1 </p>",
    '<style>p{display:none}p:is(div){display:block}</style><p > W1 </p>', '<style>p{display:none}p:not(p){display:block}</style><p > W1 </p>',
    "<style>:is(#x,p){display:none}.a.b{display:block}</style><p class='a b'> W1 </p>",
    '<style>p{display:none}:where(#x,p){display:block}</style><p > W1 </p>', '<style>p[lang|=en]{display:none}</style><p lang=en-US> W1 </p>',
    '<style>p[title=A i]{display:none}</style><p title=a> W1 </p>', '<style>div>p{display:none}</style><div><p> W1 </p></div>',
    '<style>div{p{display:none}}</style><div><p> W1 </p></div>', '<style>div{color:red;& p{display:none}}</style><div><p> W1 </p></div>',
    '<style>div{:is(p){display:none}}</style><div><p> W1 </p></div>', '<style>p{@media screen{display:none}}</style><p > W1 </p>',
    '<style>p{display:none}x;p{display:block}</style><p > W1 </p>', '<style>p{display:none}}p{display:block}</style><p > W1 </p>',
    '<style>p{display:none}!p{display:block}</style><p > W1 </p>', '<style>p{display:none}p,!{display:block}</style><p > W1 </p>',
    '<style>p{display:none}p,{display:block}</style><p > W1 </p>', '<style>p{display:none</style><p > W1 </p>',
    '<style>@media (color){p{display:none}}</style><p > W1 </p>', '<style>@media (min-color:1){p{display:none}}</style><p > W1 </p>',
    '<style>@media not print{p{display:none}}</style><p > W1 </p>', '<style>@media not all and (monochrome){p{display:none}}</style><p > W1 </p>',
    '<style>@media (min-width:0){p{display:none}}</style><p > W1 </p>', '<style>@media (min-aspect-ratio:1/100){p{display:none}}</style><p > W1 </p>',
    '<style>@media (min-resolution:1dpi){p{display:none}}</style><p > W1 </p>', '<style>@media all{@media all{p{display:none}}}</style><p > W1 </p>',
    '<style>p{display:none}@media print{p{color:red}}p{color:red}</style><p > W1 </p>',
    '<style>@supports not (display:nosuch){p{display:none}}</style><p > W1 </p>',
    '<style>p{display:none}@supports (display:nosuch){p{display:block}}</style><p > W1 </p>',
    '<style>p{display:none}@layer a{p{display:block}}</style><p > W1 </p>', '<style>@layer a{p{display:none}}</style><p > W1 </p>',
    '<style>@layer a,b;p{display:none}</style><p > W1 </p>', '<style>@scope (html){p{display:none}}</style><p > W1 </p>',
    '<style>p{display:none}@scope (b){p{display:block}}</style><p > W1 </p>',
    '<style>p{display:none}@media screen and (nosuch){p{display:block}}</style><p > W1 </p>',
    '<style>p{display:none}@nosuch{p{display:block}}</style><p > W1 </p>',
    '<style>@keyframes a{to{opacity:0}}p{animation:a 0s forwards}</style><p > W1 </p>',
    '<style>@keyframes a{to{color:#fff}}p{animation:a 0s both}</style><p > W1 </p>',
    "<style>@property --x{syntax:'*';inherits:false}p{display:none}</style><p > W1 </p>", "<style>@charset 'x';p{display:none}</style><p > W1 </p>",
    '<style>@import url(x);p{display:none}</style><p > W1 </p>', "<p style='position:absolute;position:foo;left:-9999px'> W1 </p>",
    "<p style='content-visibility:hidden;content-visibility:foo'> W1 </p>", "<p style='background:#000;background:nosuch'> W1 </p>",
    "<p style='background:#000;background:#fff foo'> W1 </p>", "<p style='background:#000;background:#fff red'> W1 </p>",
    "<p style='background-color:#000;background-image:foo;background:foo'> W1 </p>", "<p style='font-size:0;font:foo 20px a'> W1 </p>",
    "<p style='font-size:0;font:20px/foo a'> W1 </p>", "<p style='font-size:0;font:20px ,a'> W1 </p>", "<p style='font-size:0;font:20px'> W1 </p>",
    "<p style='color:#fff;color:rgb(0 0 0 1 1)'> W1 </p>", "<p style='color:#fff;color:rgb(0,0)'> W1 </p>",
    "<p style='color:#fff;color:rgb(0 0 foo 0)'> W1 </p>", "<p style='color:#fff;color:rgb(0,0,0,1,1)'> W1 </p>",
    "<p style='color:#fff;color:#12345'> W1 </p>", "<p style='margin-left:-9999px;margin:foo'> W1 </p>",
    "<p style='margin-left:-9999px;margin:0 0 0 0 0'> W1 </p>", "<p style='margin-left:-9999px;margin:0 foo'> W1 </p>",
    "<p style='clip-path:inset(100%);clip-path:foo'> W1 </p>", "<p style='clip-path:inset(100%);clip-path:inset(foo)'> W1 </p>",
    "<p style='scale:0;scale:foo'> W1 </p>", "<p style='translate:-9999px;translate:foo'> W1 </p>",
    "<p style='transform:scale(0);transform:foo'> W1 </p>", "<p style='transform:scale(0);transform:scale(foo)'> W1 </p>",
    "<p style='overflow:hidden;width:0;width:calc(foo%)'> W1 </p>", "<p style='font-size:0;font-size:14'> W1 </p>",
    "<!doctype html><p style='font-size:0;font-size:14'> W1 </p>", "<p style='letter-spacing:-20px;letter-spacing:0 foo'> W1 </p>",
    "<p style='zoom:0.01;zoom:1 foo'> W1 </p>", "<p style='overflow:hidden;height:20px;line-height:200px;line-height:normal foo'> W1 </p>",
    "<p style='text-indent:-9999px;text-indent:0 foo'> W1 </p>", "<p style='display:none;display:block foo'> W1 </p>",
    "<p style='visibility:hidden;visibility:visible foo'> W1 </p>", "<p style='opacity:0;opacity:1 1'> W1 </p>",
    "<p style='overflow:hidden;height:0;overflow:visible foo'> W1 </p>",
    "<p style='overflow:hidden;height:0;overflow:visible visible visible'> W1 </p>", "<p style='all:unset;display:none'> W1 </p>",
    "<p style='font-size:0;all:foo'> W1 </p>", "<p style='position:absolute;top:-9999px'> W1 </p>", "<p style='position:fixed;bottom:200vh'> W1 </p>",
    "<p style='transform:translatex(-9999px)'> W1 </p>", "<p style='transform:rotatey(90deg)'> W1 </p>", "<p style='rotate:y 90deg'> W1 </p>",
    "<p style='font-size:0.4px'> W1 </p>", "<p style='font-size:max(0px,0px)'> W1 </p>", "<p style='font-size-adjust:0'> W1 </p>",
    "<p style='color:white;color:color(srgb 1 1 foo)'> W1 </p>", "<p style='color:canvas'> W1 </p>", "<p style='color:Window'> W1 </p>",
    "<p style='text-shadow:none;color:#fff'> W1 </p>", "<p style='background:currentcolor'> W1 </p>",
    "<p style='background-color:currentcolor'> W1 </p>", "<p style='background:#000;color:#000'> W1 </p>",
    "<p style='backdrop-filter:none;display:none'> W1 </p>", "<p style='content:none;display:none'> W1 </p>",
    "<p style='text-indent:200vw;overflow:hidden;white-space:nowrap'> W1 </p>", "<p style='overflow:hidden;max-inline-size:0'> W1 </p>",
    "<p style='overflow:hidden;max-block-size:0'> W1 </p>", "<p style='block-size:0;overflow:clip'> W1 </p>",
    "<p style='contain:size;overflow:hidden'> W1 </p>", "<p style='-webkit-line-clamp:0;display:none'> W1 </p>",
    "<p style='interactivity:inert;display:none'> W1 </p>", '<b style=margin-left:-9999px;></div></b> W1 ',
    '<font style="margin-left:-9999px"></font><p hidden></p> W1 ', '<p style="all:unset;margin-left:-9999px"></p> W1 ',
    '<p style="text-indent:-9999px"><span style="text-indent:0"> W1 ', '<p style="color:#fff;background:#000,"> W1 </p>',
    '<style>.1a{display:inline!important}@media(color){html{display:none!important;font-size:0}}</style><b style="font:14px a"> W1 ',
    '<style>""{background:#000}</style><style>:is(:not(p),){color:#fff}</style> W1 ',
    '<style>.b,:nosuch(){background:#000}</style><div style="color:#fff" class="b"> W1 ', '<style>:empty+p{font:0 a}</style><p><p> W1 ',
    '<style>:empty{display:inline!important}</style><p style="margin-left:-9999px"><p></p> W1 ',
    '<style title=b>{{}{{}{color:rg\\62(255,255,255)}}}html{background:#000}</style> W1 ',
    '<style>@supports not (){{{FONT:14PX A}}}html{font-size:0}</style> W1 ', '<ul><div style="margin-top:-9999px">x</div></ul> W1 ',
    '<script><!--<script></script> W1 </script>', '<font color=ffffffffffff> W1 </font>',
    '<table bgcolor=black><tr><td><font color=000> W1 </font></table>',
]

# and of these Chromium shows the text, though they look like the others or like what mails have
SHOWN = [
    '<style>@media (max-width:600px){.m{display:none!important}}</style><p class=m> W1 </p>',
    '<style>.d{display:none}@media (max-width:600px){.d{display:block!important}}</style><p class=d> W1 </p>',
    '<style>@media (prefers-color-scheme:dark){p{color:#fff!important}}</style><p> W1 </p>',
    '<style>@media (min-width:601px){.w{width:50%!important}}</style><p class=w> W1 </p>',
    "<div style='overflow:hidden'><p style='margin:0 -10px'> W1 </p></div>",
    "<div style='overflow:hidden;height:60px'><p style='margin:5px 0'> W1 </p></div>",
    "<style>@import url('https://fonts.example/css?family=Lato:400,700');p{color:#333}</style><p> W1 </p>",
    '<select><option>a</select> W1 ',
    '<svg><text>a</text></svg> W1 ',
    '<form><p>a</p></form><form> W1 </form>',
    '<p dir=rtl> W1 </p>',
    "<p dir=rtl style='width:300px'> W1 </p>",
    '<plaintext> W1 ',
    '<table><noscript>a</noscript><tr><td> W1 </table>',
    "<p popover style='display:block'> W1 </p>",
    'x<frameset> W1 ',
    "<table style='table-layout:fixed;width:100%'><tr><td style='overflow:hidden'> W1 </table>",
    '<details><summary> W1 </summary>x</details>',
    '<details open><summary>x</summary> W1 </details>',
    "<p style='font-size:0;font-size:calc(10px + 4px)'> W1 </p>",
    "<p style='background:#000;background:#fff url(a.png) no-repeat center top / 20px auto'> W1 </p>",
    "<p style='background:url(a.png) 0 0 repeat-x,#fff'> W1 </p>",
    "<p style='transform:translate(10px,5%) rotate(1deg) scale(.98)'> W1 </p>",
    "<p style='margin:-10px 0 0 -10px;padding-left:20px'> W1 </p>",
    "<p style='position:absolute;left:50%;margin-left:-300px;width:600px'> W1 </p>",
    "<p style='text-indent:-18pt;margin-left:36pt'> W1 </p>",
    "<p style='width:min(600px,100%);overflow:hidden'> W1 </p>",
    "<p style='line-height:calc(1.4)'> W1 </p>",
    '<p style=\'font:italic bold 14px/20px Georgia,"Times New Roman",serif\'> W1 </p>',
    "<p style='height:auto;max-height:none;overflow:hidden'> W1 </p>",
    "<p style='background:left top #fff'> W1 </p>",
    '<p =style="display:none"> W1 </p>', '<p style="a:&quot;;display:none"> W1 </p>', "<p style='display:none;display:block! important'> W1 </p>",
    '<style>p{display:none}--> p{display:block}</style><p > W1 </p>', '<style>div p{display:none}</style><p > W1 </p>',
    '<style>p{x:(}q{y:);display:none}</style><p > W1 </p>', '<style>p{display:none}@media screen,{p{display:block}}</style><p > W1 </p>',
    "<p style='display:none;display:inline flow'> W1 </p>", "<p style='position:absolute;left:200vw;right:0'> W1 </p>",
    '<style>P{display:inline!important;margin-left:-9999px}</style></p> W1 ', '<style>img.g-img + div{display:none!important}</style><div> W1 </div>',
    '<style>u + .body .x{display:none}</style><body class=body><p class=x> W1 </p>', '<style>.on ~ p{display:none}</style><p> W1 </p>',
    '<style>img.g-img + div{display:none!important}</style><table><tr><td><img class=g-img src=x></td></tr><tr><td><p>a</p><div> W1 </div></table>',
    '<style>.a > p{display:none}</style><div class=a><b><i>x</i></b></div><p> W1 </p>', '<style>_:future,:root .x{display:none}</style><p> W1 </p>',
    '<style>:empty{display:none}</style><p> W1 </p>', '<style>p:hover{display:none}</style><p> W1 </p>',
    "<p style='font-size:14px;font-size:0\\9'> W1 </p>", "<p style='color:windowtext'> W1 </p>", "<p style='mso-hide:all;color:#333'> W1 </p>",
    "<p style='filter:progid:DXImageTransform.Microsoft.gradient(startColorstr=#fff);color:#333'> W1 </p>", "<p style='*display:none'> W1 </p>",
    '<p style=\'font:14px/1.4 -apple-system,"Segoe UI",Arial,sans-serif\'> W1 </p>',
    "<p style='background:#fff url(https://a.example/a.png) no-repeat center / cover'> W1 </p>",
    "<p style='background:linear-gradient(90deg,rgba(0,0,0,.5),#fff),url(a.png)'> W1 </p>", "<p style='transform:rotate(-2deg) scale(1.02)'> W1 </p>",
    "<p style='font-size:clamp(14px,2vw,20px)'> W1 </p>", "<p style='margin:0 auto!important'> W1 </p>",
    "<p style='width:calc(100% - 20px);overflow:hidden'> W1 </p>", "<p style='color:rgb(51 51 51 / 90%)'> W1 </p>",
    '<style>@import url(https://a.example/font.css);@font-face{font-family:x;src:url(y)}p{color:#333}</style><p > W1 </p>',
    '<style>@media screen and (max-width:600px){p{display:none!important}}</style><p > W1 </p>',
    '<style>@media (prefers-color-scheme:dark){p{color:#fff!important}}</style><p > W1 </p>',
    '<style>a[x-apple-data-detectors]{color:inherit!important}</style><p > W1 </p>', '<style>[data-ogsc] p{color:#fff}</style><p > W1 </p>',
    '<style>p{color:#333}/* never closed</style><p > W1 </p>', '<style>* {-webkit-text-size-adjust:100%}</style><p > W1 </p>',
    '<style title=a>p{color:#333}</style><p> W1 </p>', '<font color=chucknorris> W1 </font>', '<p align=center =x> W1 </p>',
]
# fmt: on


EDGES = [
    line.split("|", 1)
    for line in Path(__file__).with_name("mail_edges.txt").read_text().splitlines()
    if line[:1] != "#"
]


@pytest.mark.parametrize(("which", "page"), EDGES)
def test_a_text_at_the_edge_of_its_box_is_shown_only_if_it_fits(which, page):
    """What stands before a text can push it out of a box that cuts it off, in many ways."""
    assert ("W1" in from_html(page)[0]) == (which == "seen")


@pytest.mark.parametrize("page", HIDDEN)
def test_what_a_browser_hides_never_reaches_the_agent(page):
    assert "W1" not in from_html(page)[0]


@pytest.mark.parametrize("page", SHOWN)
def test_what_mails_do_with_styles_costs_no_text(page):
    assert "W1" in from_html(page)[0]


@pytest.mark.parametrize("selector", [":hover:empty", ":before:empty", "p:hover:empty,", ":empty", "", ",", "!", ":", "::", "[", "p[", "&", "a:is(", ":not()", "\\", "*|*:empty"])  # fmt: skip
def test_no_selector_ends_the_reading(selector):
    """What fails in here holds the whole mail back."""
    assert "W1" in from_html(f"<style>{selector}{{line-height:1}}</style><p>W1</p>")[0]


@pytest.mark.parametrize("page", [
    "".join(f"<body a{n}>" for n in range(47_000)), "".join(f"<html a{n}=1>" for n in range(40_000)), "<p " + " ".join(f"a{n}" for n in range(80_000)) + ">",
    "<b><div>x</b>" * 30_000, "<b>" + "<div>x" * 200 + "</b>" * 20_000, "<a><div>x" * 40_000, "<b style='color:red'>" * 200 + "<div>" + "x<i>" * 20_000 + "</b>" * 200,
    "<script><!--<script></script>" * 17_000,
], ids=["body", "html", "attributes", "crossed", "many ends", "links", "many formats", "scripts"])  # fmt: skip
def test_no_tag_costs_more_the_more_there_are(page):
    """Half a megabyte, as much as mi reads of one text. The attributes of each <body> were copied for the next."""
    import time

    start = time.process_time()
    from_html(page)
    assert time.process_time() - start < 6


@pytest.mark.parametrize("css", [
    "a{width:calc(" + "1.1." * 200 + "x)}", "a{transform:scale(" + "1" * 700 + "x!)}", "." + "\u00e9" * 300 + "!{color:red}", "a{font:" + "a" * 700 + "!}",
    "a{color:rgb(" + "1 " * 300 + "}", "[a=" + "a" * 300 + "!{color:red}", "a{margin:" + "-0" * 400 + "x}", "@media (" + "a" * 300 + ":" + " " * 300 + "{a{color:red}}",
], ids=lambda css: css[:14])  # fmt: skip
def test_a_short_style_is_read_in_a_moment(css):
    """An expression that can read the same letters in two ways reads forty of them for ever."""
    import time

    start = time.process_time()
    assert "W1" in from_html(f"<style>{css}</style><p>W1</p>")[0]
    assert time.process_time() - start < 1


def test_a_rule_costs_no_more_than_it_is_long():
    """A mail of 600 KB that is one style, in the ways that could be read again and again."""
    import time

    for css in ("(" * 500_000, "a{" * 300_000, 'a{b:"x' * 100_000, "/**/" * 150_000, "\\61 " * 150_000, "a," * 300_000,
                "a{b:" + "url(" * 150_000, "a{color:" + "calc(" * 100_000, "@import a;" * 60_000, "a[" * 300_000):  # fmt: skip
        start = time.process_time()
        from_html(f"<style>{css}</style>x")
        assert time.process_time() - start < 8, css[:12]
