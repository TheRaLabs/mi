// mi's dialog on macOS: a short question, with the rest behind "Details".
//
//   osascript -l JavaScript dialog.js KIND SECONDS BRIEF TEXT
//
// KIND "value" has a hidden field and prints what was typed. KIND "allow" prints Allow or
// Deny. TEXT is the whole question, and its first line is the title. With a BRIEF, that is
// shown and the rest of TEXT is under Details; without one, all of TEXT is shown. Both are
// arguments that are only ever drawn, and what was typed stays in this process until it is
// printed.
//
// `display dialog` can't do this: it takes three buttons at most, and can't grow.

ObjC.import("AppKit");
ObjC.import("CoreGraphics");

const WIDTH = 440, GAP = 10, SHOW = 62, TALLEST = 240;
const AROUND = 240; // the height of everything but the body and Details

function run([kind, seconds, brief, text]) {
  // nobody is at a screen here (ssh, a daemon): the error `display dialog` gives for that
  if (ObjC.castRefToObject($.CGSessionCopyCurrentDictionary()).isNil())
    fail("No user interaction allowed.", -1713);
  const app = $.NSApplication.sharedApplication;
  app.setActivationPolicy($.NSApplicationActivationPolicyAccessory);
  app.mainMenu = editMenu(); // without one, Cmd-V does nothing in the field
  const d = build(app, kind, brief, text);
  d.target.performSelectorWithObjectAfterDelayInModes(
    "giveUp:", null, Number(seconds), $([$.NSModalPanelRunLoopMode]));
  const yes = ask(app, d) === $.NSAlertFirstButtonReturn; // giving up isn't a yes
  if (kind === "allow") return yes ? "Allow" : "Deny";
  if (!yes) fail("User canceled.", -128);
  return ObjC.unwrap(d.field().stringValue);
}

// The one step that shows anything or takes the keyboard: the tests put their own here.
function ask(app, d) {
  app.activateIgnoringOtherApps(true);
  return d.alert.runModal;
}

function screen() {
  return $.NSScreen.mainScreen.visibleFrame.size.height;
}

function fail(message, number) {
  const error = new Error(message);
  error.errorNumber = number;
  throw error;
}

function build(app, kind, brief, text) {
  const alert = $.NSAlert.alloc.init, d = { alert };
  const [title, ...rest] = text.split("\n");
  // the field and the buttons say these
  const whole = rest.join("\n").replace(/\n(\(hidden as you type\)|Allow this (run|request)\?)$/, "").trimEnd()
    .replace(/^\n/, "");
  alert.messageText = title.replace(/:$/, "");
  alert.window.title = "mi";
  alert.icon = tile("mi"); // an alert shows no window title, so this says who is asking
  d.body = label(brief || whole, $.NSFont.systemFontOfSize(13), $.NSColor.labelColor);
  const rows = [d.body];
  const button = (title, action) => $.NSButton.buttonWithTitleTargetAction(title, d.target, action);

  ObjC.registerSubclass({
    name: "MiDialogTarget",
    methods: {
      "giveUp:": { types: ["void", ["id"]], implementation: () => app.abortModal },
      "set:": { types: ["void", ["id"]], implementation: () => alert.buttons.js[0].performClick(null) },
      "show:": { types: ["void", ["id"]], implementation: () => d.toggleShown() },
      // macOS would correct a typed key's "spelling", and expand the user's shortcuts in it
      "controlTextDidBeginEditing:": {
        types: ["void", ["id"]],
        implementation: () => {
          const editor = d.field().currentEditor;
          editor.automaticSpellingCorrectionEnabled = false;
          editor.automaticTextReplacementEnabled = false;
        },
      },
      "details:": { types: ["void", ["id"]], implementation: () => d.toggleDetails() },
    },
  });
  // Return and Escape both deny. The buttons' own keys can't say so: a button has one, and
  // macOS takes Return away from it while the window isn't in front
  ObjC.registerSubclass({
    name: "MiDialogView",
    superclass: "NSView",
    methods: {
      "performKeyEquivalent:": {
        types: ["bool", ["id"]],
        implementation: (event) => {
          if (kind !== "allow" || !["\r", "\u001b"].includes(event.charactersIgnoringModifiers.js))
            return false;
          alert.buttons.js[1].performClick(null);
          return true;
        },
      },
    },
  });
  d.target = $.MiDialogTarget.alloc.init;

  if (kind === "value") {
    alert.addButtonWithTitle("Set");
    alert.addButtonWithTitle("Cancel"); // Escape presses it, by its name
    const row = $.NSView.alloc.initWithFrame($.NSMakeRect(0, 0, WIDTH, 28));
    // a field can't be unhidden, so there are two in one place, and one is seen
    const fields = [$.NSSecureTextField, $.NSTextField].map((kind) => {
      const field = kind.alloc.initWithFrame($.NSMakeRect(0, 2, WIDTH - SHOW - GAP, 24));
      field.cell.scrollable = true;
      field.delegate = d.target;
      field.target = d.target; // Return sets
      field.action = "set:";
      field.cell.sendsActionOnEndEditing = false; // and Tab doesn't
      row.addSubview(field);
      return field;
    });
    d.show = button("Show", "show:");
    d.show.frame = $.NSMakeRect(WIDTH - SHOW, 0, SHOW, 28);
    row.addSubview(d.show);
    rows.push(row);
    let hide = true;
    d.field = () => fields[hide ? 0 : 1];
    d.look = () => {
      fields[0].hidden = !hide;
      fields[1].hidden = hide;
      d.show.title = hide ? "Show" : "Hide";
      alert.window.makeFirstResponder(d.field());
    };
    d.toggleShown = () => {
      const typed = d.field().stringValue;
      d.field().stringValue = "";
      hide = !hide;
      d.field().stringValue = typed;
      d.look();
      d.field().currentEditor.selectedRange = $.NSMakeRange(typed.length, 0);
    };
  } else {
    const allow = alert.addButtonWithTitle("Allow"), deny = alert.addButtonWithTitle("Deny");
    allow.keyEquivalent = ""; // Return denies
    deny.keyEquivalent = "\r";
    alert.window.initialFirstResponder = deny; // Space presses the button that has the focus
  }

  if (brief) {
    d.more = button("", "details:");
    d.more.bordered = false;
    // the buttons stay on a small screen, however long the body is
    const room = screen() - AROUND - d.body.frame.size.height;
    d.box = scrolling(whole, Math.max(40, Math.min(TALLEST, room)));
    rows.push(d.more, d.box);
    d.box.hidden = true;
    d.toggleDetails = () => {
      d.box.hidden = !d.box.isHidden;
      stack();
    };
  }
  const all = $.MiDialogView.alloc.init;
  rows.forEach((row) => all.addSubview(row));
  function stack() {
    if (d.more) {
      d.more.title = d.box.isHidden ? "▸ Details" : "▾ Details";
      d.more.sizeToFit;
    }
    const seen = rows.filter((row) => !row.isHidden);
    const tall = seen.reduce((sum, row) => sum + row.frame.size.height + GAP, -GAP);
    all.setFrameSize($.NSMakeSize(WIDTH, tall));
    let top = tall;
    for (const row of seen) {
      top -= row.frame.size.height;
      row.setFrameOrigin($.NSMakePoint(0, top));
      top -= GAP;
    }
    alert.accessoryView = all;
    alert.layout;
  }
  stack();
  if (d.look) d.look();
  return d;
}

// mi indents the words that aren't its own (an agent's, a model's). They are drawn in a
// fixed width, in which mi's longest line fits. If one wraps all the same, the rest goes
// deeper: never to the edge, where mi's own lines start, nor to where a new argument does.
function drawn(words, font, color) {
  const all = $.NSMutableAttributedString.alloc.init;
  all.mutableString.setString(words);
  let start = 0;
  for (const line of words.split("\n")) {
    const style = $.NSMutableParagraphStyle.alloc.init, indent = line.match(/^ */)[0];
    const face = indent ? $.NSFont.monospacedSystemFontOfSizeWeight(11, 0) : font;
    style.headIndent = !indent ? 0 : $(indent + "    ").sizeWithAttributes($({ NSFont: face })).width;
    style.baseWritingDirection = $.NSWritingDirectionLeftToRight; // whatever its first letter
    style.lineBreakMode = indent ? $.NSLineBreakByCharWrapping : $.NSLineBreakByWordWrapping;
    const range = $.NSMakeRange(start, Math.min(line.length + 1, words.length - start));
    all.addAttributesRange($({ NSFont: face, NSColor: color, NSParagraphStyle: style }), range);
    start += line.length + 1; // and its line break
  }
  return all;
}

function label(words, font, color) {
  const view = $.NSTextField.labelWithAttributedString(drawn(words, font, color));
  view.usesSingleLineMode = false;
  view.cell.wraps = true;
  const size = view.cell.cellSizeForBounds($.NSMakeRect(0, 0, WIDTH, 10000));
  view.setFrameSize($.NSMakeSize(WIDTH, Math.ceil(size.height)));
  return view;
}

function scrolling(words, tallest) {
  const font = $.NSFont.monospacedSystemFontOfSizeWeight(11, 0);
  const view = label(words, font, $.NSColor.secondaryLabelColor);
  const tall = Math.min(view.frame.size.height, tallest);
  const box = $.NSScrollView.alloc.initWithFrame($.NSMakeRect(0, 0, WIDTH, tall));
  box.hasVerticalScroller = true;
  box.drawsBackground = false;
  box.documentView = view;
  return box;
}

function tile(name) {
  const size = 40, image = $.NSImage.alloc.initWithSize($.NSMakeSize(size, size));
  const words = $(name), look = $({
    NSFont: $.NSFont.systemFontOfSizeWeight(19, 0.4), NSColor: $.NSColor.whiteColor });
  const box = words.sizeWithAttributes(look);
  image.lockFocus;
  $.NSColor.colorWithSRGBRedGreenBlueAlpha(0.18, 0.36, 0.85, 1).setFill;
  $.NSBezierPath.bezierPathWithRoundedRectXRadiusYRadius(
    $.NSMakeRect(0, 0, size, size), 10, 10).fill;
  words.drawAtPointWithAttributes(
    $.NSMakePoint((size - box.width) / 2, (size - box.height) / 2), look);
  image.unlockFocus;
  return image;
}

function editMenu() {
  const menu = $.NSMenu.alloc.init, item = $.NSMenuItem.alloc.init, edit = $.NSMenu.alloc.init;
  for (const [title, action, key] of [["Cut", "cut:", "x"], ["Copy", "copy:", "c"],
    ["Paste", "paste:", "v"], ["Select All", "selectAll:", "a"], ["Undo", "undo:", "z"]])
    edit.addItemWithTitleActionKeyEquivalent(title, action, key);
  item.submenu = edit;
  menu.addItem(item);
  return menu;
}
