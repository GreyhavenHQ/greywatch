#import <Cocoa/Cocoa.h>
#import <InstallerPlugins/InstallerPlugins.h>

// Post-Install "Setup" section: walks the user through bringing the proxy online —
// approve the system extension, add the proxy configuration, trust the MITM CA —
// then launches the app. Each step shells out to the **app itself** in a headless
// `--install-step` mode (see InstallStep.swift), so the operations run under the
// app's identity: the NE config and system-extension activation are owned by the
// app, and normal launch reuses them instead of re-prompting. Runs after Install,
// so the app is already on disk.
//
// Objective-C because InstallerPlugins is `requires !swift`.

static NSString *const kAppPath = @"/Applications/Greywatch.app";
static NSString *const kAppExec = @"/Applications/Greywatch.app/Contents/MacOS/GreywatchEE";
static NSString *const kTeamID = @"J3637Z43TR";
static NSString *const kNEBundleID = @"co.greywatch.app.ne";
static NSString *const kESFBundleID = @"co.greywatch.app.esf";

#pragma mark - helpers

// Run the app binary with `args` (e.g. @[@"--install-step", @"proxy"]); call
// `done(exitCode)` on the main queue. 0 ok, 2 permission denied / not-done,
// 1 (or other) error, -1 couldn't launch.
static void openExtensionSettings(void); // defined below

// Printed by the headless step (ProxySetup.openSettingsSignal) when the system
// extension-approval alert appears. The step is a background process and can't
// raise System Settings above us, so it asks us — the foreground installer — to do
// the focused, kill-first open. Keep in sync with openSettingsSignal.
static NSString *const kOpenSettingsSignal = @"GREYWATCH-OPEN-NE-SETTINGS";
// The ES extension approval step prints this instead (ProxySetup.openEsfSettings-
// Signal), so the installer opens the Endpoint Security extensions sheet, not the
// Network Extensions one.
static NSString *const kOpenEsfSettingsSignal = @"GREYWATCH-OPEN-ESF-SETTINGS";

// The extension-point sheet openExtensionSettings() navigates to. Set by runStep
// when it sees a signal, so the same open path serves both extensions.
static NSString *const kNEExtensionPoint = @"com.apple.system_extension.network_extension.extension-point";
static NSString *const kESFExtensionPoint = @"com.apple.system_extension.endpoint_security.extension-point";
static NSString *gExtensionPoint = @"com.apple.system_extension.network_extension.extension-point";

// Open the Network Extensions toggle once the user dismisses the approval alert —
// not the instant it appears. There's no "button pressed" callback, but the
// activation tells us: tapping OK closes the alert and the installer becomes active
// again (→ open it for them, focused); tapping "Open System Settings" makes the OS
// open System Settings itself (→ stand down, it's already handled). One-shot.
static BOOL gAwaitingAlertDismiss = NO;
static id gAlertDismissToken = nil;
// Tear down the activation observer and clear the latch. Must run when the step
// ends too — not only on a qualifying activation — or a step that errors/times
// out before the alert appears (or where the user wanders to an unrelated app
// and never returns to the installer) leaves the latch stuck YES, so the next
// `if (gAwaitingAlertDismiss) return;` silently kills auto-open for the session.
static void disarmOpenSettingsOnDismiss(void) {
    if (!gAwaitingAlertDismiss) return;
    gAwaitingAlertDismiss = NO;
    if (gAlertDismissToken) {
        [NSWorkspace.sharedWorkspace.notificationCenter removeObserver:gAlertDismissToken];
        gAlertDismissToken = nil;
    }
}
static void armOpenSettingsOnDismiss(void) {
    if (gAwaitingAlertDismiss) return;
    gAwaitingAlertDismiss = YES;
    NSNotificationCenter *nc = NSWorkspace.sharedWorkspace.notificationCenter;
    gAlertDismissToken = [nc addObserverForName:NSWorkspaceDidActivateApplicationNotification
                            object:nil
                             queue:NSOperationQueue.mainQueue
                        usingBlock:^(NSNotification *note) {
        NSRunningApplication *app = note.userInfo[NSWorkspaceApplicationKey];
        NSString *bid = app.bundleIdentifier;
        if ([bid isEqualToString:@"com.apple.systempreferences"]) {
            // "Open System Settings" — the OS opened it; leave it alone.
            disarmOpenSettingsOnDismiss();
        } else if ([bid isEqualToString:@"com.apple.installer"]) {
            // "OK" — alert gone, installer back in front. Open the toggle, focused.
            disarmOpenSettingsOnDismiss();
            openExtensionSettings();
        }
        // Any other app (incl. the alert's own process): keep waiting.
    }];
}

static void runStep(NSArray<NSString *> *args, void (^done)(int)) {
    NSTask *task = [[NSTask alloc] init];
    task.executableURL = [NSURL fileURLWithPath:kAppExec];
    task.arguments = args;
    // Watch the step's stdout for the "open settings" signal.
    NSPipe *outPipe = [NSPipe pipe];
    task.standardOutput = outPipe;
    outPipe.fileHandleForReading.readabilityHandler = ^(NSFileHandle *fh) {
        NSData *d = fh.availableData;
        if (d.length == 0) { fh.readabilityHandler = nil; return; }
        NSString *s = [[NSString alloc] initWithData:d encoding:NSUTF8StringEncoding];
        BOOL ne = [s containsString:kOpenSettingsSignal];
        BOOL esf = [s containsString:kOpenEsfSettingsSignal];
        if (ne || esf) {
            dispatch_async(dispatch_get_main_queue(), ^{
                gExtensionPoint = esf ? kESFExtensionPoint : kNEExtensionPoint;
                armOpenSettingsOnDismiss();
            });
        }
    };
    task.terminationHandler = ^(NSTask *t) {
        outPipe.fileHandleForReading.readabilityHandler = nil;
        int code = (t.terminationReason == NSTaskTerminationReasonExit)
            ? (int)t.terminationStatus : 1;
        dispatch_async(dispatch_get_main_queue(), ^{
            // The observer's lifetime is the step's: if it never saw a qualifying
            // activation, drop it now so the next attempt can re-arm.
            disarmOpenSettingsOnDismiss();
            done(code);
        });
    };
    NSError *error = nil;
    if (![task launchAndReturnError:&error]) {
        NSLog(@"Greywatch Installer: couldn't run %@: %@", args, error);
        dispatch_async(dispatch_get_main_queue(), ^{ done(-1); });
    }
}

// The "(short/build)" text that `systemextensionsctl list` shows for the
// extension inside the app that was just installed. nil when its Info.plist
// cannot be read.
static NSString *bundledSysexVersion(NSString *bundleID) {
    NSString *plist = [NSString stringWithFormat:
        @"%@/Contents/Library/SystemExtensions/%@.systemextension/Contents/Info.plist",
        kAppPath, bundleID];
    NSDictionary *info = [NSDictionary dictionaryWithContentsOfFile:plist];
    NSString *shortVersion = info[@"CFBundleShortVersionString"];
    NSString *build = info[@"CFBundleVersion"];
    if (![shortVersion isKindOfClass:NSString.class] || ![build isKindOfClass:NSString.class]) return nil;
    return [NSString stringWithFormat:@"(%@/%@)", shortVersion, build];
}

typedef NS_ENUM(NSInteger, SysexState) {
    SysexStateNone,    // no active extension with this id
    SysexStateOther,   // an active extension of another version (an upgrade)
    SysexStateCurrent, // the extension of the installed app is active
};

// On an upgrade the extension of the old app stays active until the app asks
// macOS to replace it. An extension step must not count that one as done:
// the later checks (Full Disk Access) would ask the old extension, and the
// replacement would happen only after the installer, with no check at all.
static SysexState sysexStateFor(NSString *bundleID) {
    NSPipe *pipe = [NSPipe pipe];
    NSTask *task = [[NSTask alloc] init];
    task.executableURL = [NSURL fileURLWithPath:@"/usr/bin/systemextensionsctl"];
    task.arguments = @[ @"list" ];
    task.standardOutput = pipe;
    if (![task launchAndReturnError:nil]) return SysexStateNone;
    NSData *data = [pipe.fileHandleForReading readDataToEndOfFile];
    [task waitUntilExit];
    NSString *list = [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding];
    // The trailing space keeps "…app.ne " apart from a longer identifier.
    NSString *idText = [bundleID stringByAppendingString:@" "];
    NSString *version = bundledSysexVersion(bundleID);
    __block SysexState state = SysexStateNone;
    [list enumerateLinesUsingBlock:^(NSString *line, BOOL *stop) {
        if (![line containsString:kTeamID] || ![line containsString:idText] ||
            ![line containsString:@"activated enabled"]) {
            return;
        }
        // Version not readable: as before this check, an active extension counts.
        if (!version || [line containsString:[idText stringByAppendingString:version]]) {
            state = SysexStateCurrent;
            *stop = YES;
        } else {
            state = SysexStateOther;
        }
    }];
    return state;
}

// Set when this session replaced the ES extension (an upgrade): the new
// extension process may still be starting when the Full Disk Access pane asks
// it for its status.
static BOOL gEsfReplaced = NO;

// Bring Installer back to the front after a step's prompt/System Settings stole
// focus, so the user sees the next pane.
static void focusInstaller(void) {
    NSArray<NSRunningApplication *> *apps =
        [NSRunningApplication runningApplicationsWithBundleIdentifier:@"com.apple.installer"];
    for (NSRunningApplication *app in apps) {
        [app activateWithOptions:NSApplicationActivateAllWindows];
    }
}

// Open System Settings directly to the Network Extensions toggle sheet (where the
// user flips Greywatch's extension on). This is the only URL that reaches it — the
// system-extension pane is hosted inside Login Items & Extensions, not navigable by
// its own id. x-apple.systempreferences: won't re-navigate if System Settings is
// already open, so quit it first.
static void openExtensionSettings(void) {
    NSURL *url = [NSURL URLWithString:
                  [@"x-apple.systempreferences:com.apple.ExtensionsPreferences?extensionPointIdentifier="
                   stringByAppendingString:gExtensionPoint]];
    NSArray<NSRunningApplication *> *running =
        [NSRunningApplication runningApplicationsWithBundleIdentifier:@"com.apple.systempreferences"];
    if (running.count == 0) {
        [NSWorkspace.sharedWorkspace openURL:url];
        return;
    }
    for (NSRunningApplication *a in running) [a terminate];
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.4 * NSEC_PER_SEC)),
                   dispatch_get_main_queue(), ^{ [NSWorkspace.sharedWorkspace openURL:url]; });
}

// Open System Settings → Privacy & Security → Full Disk Access, where the user
// enables the ES extension so it can create its client. Unlike the system-
// extension approval there is no OS prompt for FDA — the user toggles it here.
static void openFullDiskAccessSettings(void) {
    NSURL *url = [NSURL URLWithString:
                  @"x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles"];
    [NSWorkspace.sharedWorkspace openURL:url];
}

#pragma mark - base pane (programmatic view + helpers)

@interface SetupPane : InstallerPane
@property (strong) NSView *paneView;
@property (strong) NSTextField *heading;
@property (strong) NSTextField *blurb;
@property (strong) NSButton *actionButton;
@property (strong) NSTextField *errorLabel;
@property (strong) NSTextField *busyHint;
@property (strong) NSProgressIndicator *spinner;
@end

@implementation SetupPane

- (NSView *)contentView {
    if (!_paneView) _paneView = [self buildView];
    return _paneView;
}

// Greywatch accent (mint), matching the DMG/app brand.
static NSColor *GWMint(void) {
    return [NSColor colorWithSRGBRed:0.36 green:0.80 blue:0.60 alpha:1.0];
}

- (NSView *)buildView {
    NSView *c = [[NSView alloc] initWithFrame:NSMakeRect(0, 0, 480, 300)];
    NSColor *mint = GWMint();
    NSMutableArray<NSView *> *rows = [NSMutableArray array];

    // Signature: the step's glyph in a rounded mint-tint tile. The symbol encodes
    // what the step actually does, so it reads as wayfinding, not decoration.
    NSView *tile = nil;
    NSString *sym = [self iconSymbolName];
    if (sym.length) {
        tile = [[NSView alloc] init];
        tile.wantsLayer = YES;
        tile.layer.backgroundColor = [mint colorWithAlphaComponent:0.14].CGColor;
        tile.layer.cornerRadius = 15;
        tile.translatesAutoresizingMaskIntoConstraints = NO;
        NSImage *img = [NSImage imageWithSystemSymbolName:sym accessibilityDescription:nil];
        img = [img imageWithSymbolConfiguration:
               [NSImageSymbolConfiguration configurationWithPointSize:30 weight:NSFontWeightRegular]];
        NSImageView *iv = [NSImageView imageViewWithImage:img];
        iv.contentTintColor = mint;
        iv.translatesAutoresizingMaskIntoConstraints = NO;
        [tile addSubview:iv];
        [NSLayoutConstraint activateConstraints:@[
            [tile.widthAnchor constraintEqualToConstant:60],
            [tile.heightAnchor constraintEqualToConstant:60],
            [iv.centerXAnchor constraintEqualToAnchor:tile.centerXAnchor],
            [iv.centerYAnchor constraintEqualToAnchor:tile.centerYAnchor],
        ]];
        [rows addObject:tile];
    }

    _heading = [NSTextField labelWithString:[self headingText]];
    _heading.font = [NSFont systemFontOfSize:18 weight:NSFontWeightSemibold];
    [rows addObject:_heading];

    _blurb = [NSTextField wrappingLabelWithString:[self blurbText]];
    _blurb.font = [NSFont systemFontOfSize:13];
    _blurb.textColor = NSColor.secondaryLabelColor;
    _blurb.preferredMaxLayoutWidth = 430;
    [rows addObject:_blurb];

    _actionButton = [NSButton buttonWithTitle:[self buttonText] target:self action:@selector(onAction:)];
    _actionButton.controlSize = NSControlSizeLarge;
    _actionButton.bezelColor = mint; // branded primary action
    if ([self buttonText].length == 0) _actionButton.hidden = YES;
    [rows addObject:_actionButton];

    _spinner = [[NSProgressIndicator alloc] init];
    _spinner.style = NSProgressIndicatorStyleSpinning;
    _spinner.controlSize = NSControlSizeSmall;
    _spinner.displayedWhenStopped = NO;
    [rows addObject:_spinner];

    // Shown while a step runs: the step raises a system prompt (extension approval,
    // proxy "Allow", Touch ID) — tell the user to look for it so a prompt that lands
    // behind the installer doesn't leave them on a silent spinner.
    _busyHint = [NSTextField wrappingLabelWithString:@""];
    _busyHint.font = [NSFont systemFontOfSize:11];
    _busyHint.textColor = NSColor.secondaryLabelColor;
    _busyHint.preferredMaxLayoutWidth = 430;
    _busyHint.hidden = YES;
    [rows addObject:_busyHint];

    _errorLabel = [NSTextField wrappingLabelWithString:@""];
    _errorLabel.font = [NSFont systemFontOfSize:11];
    _errorLabel.textColor = NSColor.systemRedColor;
    _errorLabel.preferredMaxLayoutWidth = 430;
    [rows addObject:_errorLabel];

    NSStackView *stack = [NSStackView stackViewWithViews:rows];
    stack.orientation = NSUserInterfaceLayoutOrientationVertical;
    stack.alignment = NSLayoutAttributeLeading;
    stack.spacing = 10;
    if (tile) [stack setCustomSpacing:18 afterView:tile];
    [stack setCustomSpacing:18 afterView:_blurb];
    stack.translatesAutoresizingMaskIntoConstraints = NO;
    [c addSubview:stack];
    [NSLayoutConstraint activateConstraints:@[
        [stack.leadingAnchor constraintEqualToAnchor:c.leadingAnchor constant:24],
        [stack.trailingAnchor constraintEqualToAnchor:c.trailingAnchor constant:-24],
        [stack.topAnchor constraintEqualToAnchor:c.topAnchor constant:28],
    ]];
    return c;
}

- (NSString *)iconSymbolName { return nil; }
- (NSString *)headingText { return @""; }
- (NSString *)blurbText { return @""; }
- (NSString *)buttonText { return @""; }
- (NSString *)title { return @"Set Up"; }
- (BOOL)alreadyDone { return NO; }
- (void)onAction:(id)sender {}

- (void)willEnterPane:(InstallerSectionDirection)dir {
    [super willEnterPane:dir];
    if (dir == InstallerDirectionForward && [self alreadyDone]) {
        [self setNextEnabled:YES];
        [self gotoNextPane];
        return;
    }
    [self setNextEnabled:[self buttonText].length == 0 || dir == InstallerDirectionBackward];
    [self setPreviousEnabled:NO];
}

- (void)setBusy:(BOOL)busy {
    if (busy) { [self.spinner startAnimation:nil]; } else { [self.spinner stopAnimation:nil]; }
    self.actionButton.enabled = !busy;
    self.busyHint.stringValue = busy ? @"Approve the prompt that appears to continue." : @"";
    self.busyHint.hidden = !busy;
}

- (void)showError:(NSString *)msg { self.errorLabel.stringValue = msg ?: @""; }

- (void)advance {
    // A step just finished (its prompt/System Settings had focus) — pull the
    // installer back to the front so the next pane is visible.
    focusInstaller();
    [self setNextEnabled:YES];
    [self gotoNextPane];
}

@end

#pragma mark - panes

// 1. Heads-up (info only).
@interface HeadsUpPane : SetupPane @end
@implementation HeadsUpPane
- (NSString *)title { return @"Set Up Greywatch"; }
- (NSString *)iconSymbolName { return @"shield.lefthalf.filled"; }
- (NSString *)headingText { return @"Finish setting up Greywatch"; }
- (NSString *)blurbText {
    return @"The next steps bring the proxy online: approve the system extension, "
            "allow the proxy configuration, and trust the inspection certificate. "
            "Each is one click (the certificate uses Touch ID). Greywatch opens "
            "when you're done.";
}
@end

// Base of the two extension steps. Three cases on entry:
//  - the extension of the installed app is active: skip the step;
//  - an extension of another version is active (an upgrade): replace it now,
//    with no click. macOS keeps the user's approval for a replacement, so
//    usually nothing is asked;
//  - no active extension: the user clicks, and approves the macOS prompt.
@interface ExtensionPane : SetupPane
- (NSString *)extensionID;
- (NSString *)stepName;        // the --install-step operation
- (NSString *)replaceHeading;
- (NSString *)failureText;
@end
@implementation ExtensionPane {
    BOOL _waiting;     // an activation request is in flight
    SysexState _state; // from the last alreadyDone: one list run per pane entry
}
- (NSString *)extensionID { return @""; }
- (NSString *)stepName { return @""; }
- (NSString *)replaceHeading { return @""; }
- (NSString *)failureText { return @""; }
- (BOOL)alreadyDone {
    // `systemextensionsctl list` blocks the main thread, so its result is kept
    // for willEnterPane below.
    _state = sysexStateFor([self extensionID]);
    return _state == SysexStateCurrent;
}
- (void)willEnterPane:(InstallerSectionDirection)dir {
    _state = SysexStateNone;
    [super willEnterPane:dir]; // forward: asks alreadyDone, and skips the step when done
    if (dir != InstallerDirectionForward || _waiting) return;
    if (_state == SysexStateOther) {
        [self contentView]; // the labels below exist only after the first build
        self.heading.stringValue = [self replaceHeading];
        self.blurb.stringValue = @"Greywatch replaces the extension of the version that was "
                                 @"installed before. This continues automatically.";
        [self startStep:YES];
    }
}
- (void)onAction:(id)sender {
    // The first click submits the activation (raising macOS's approval prompt) and
    // waits for approval, auto-advancing when done. While waiting the button stays
    // live as "Open System Settings", deep-linking to the exact extensions toggle
    // sheet (the request keeps running — clicking doesn't start a new one).
    if (_waiting) {
        openExtensionSettings();
        return;
    }
    [self startStep:NO];
}
- (void)startStep:(BOOL)replacing {
    _waiting = YES;
    if (replacing && [[self extensionID] isEqualToString:kESFBundleID]) gEsfReplaced = YES;
    [self showError:@""];
    [self.spinner startAnimation:nil];
    self.busyHint.stringValue = replacing
        ? @"If macOS asks for approval, approve the prompt — or click Open System Settings "
          @"and toggle Greywatch on."
        : @"Approve the prompt that appears — this continues automatically. "
          @"Or click Open System Settings and toggle Greywatch on.";
    self.busyHint.hidden = NO;
    self.actionButton.title = @"Open System Settings"; // stays enabled
    runStep(@[ @"--install-step", [self stepName] ], ^(int code) {
        self->_waiting = NO;
        [self.spinner stopAnimation:nil];
        self.busyHint.hidden = YES;
        if (code == 0) {
            [self advance];
            return;
        }
        // The click path from here on: the texts of a first approval.
        self.heading.stringValue = [self headingText];
        self.blurb.stringValue = [self blurbText];
        self.actionButton.title = [self buttonText];
        if (code == 2) {
            [self showError:[NSString stringWithFormat:
                @"Approval was cancelled. Click %@ to try again.", [self buttonText]]];
        } else {
            [self showError:[self failureText]];
            [self setNextEnabled:YES];
        }
    });
}
@end

// 2. Approve the system extension.
@interface ApproveSysexPane : ExtensionPane @end
@implementation ApproveSysexPane
- (NSString *)title { return @"System Extension"; }
- (NSString *)iconSymbolName { return @"puzzlepiece.extension.fill"; }
- (NSString *)headingText { return @"Allow the network extension"; }
- (NSString *)blurbText {
    return @"macOS will ask you to allow Greywatch's network extension. Click below and "
            "approve the prompt — or open System Settings and toggle Greywatch on.";
}
- (NSString *)buttonText { return @"Allow System Extension"; }
- (NSString *)extensionID { return kNEBundleID; }
- (NSString *)stepName { return @"sysex"; }
- (NSString *)replaceHeading { return @"Updating the network extension"; }
- (NSString *)failureText {
    return @"Couldn't install the system extension. You can finish setup from the app.";
}
@end

// 2b. Approve the Endpoint Security (filesystem monitoring) extension. A separate
// system extension from the network one, approved separately in the same System
// Settings sheet — so it gets its own step.
@interface ApproveEndpointSecurityPane : ExtensionPane @end
@implementation ApproveEndpointSecurityPane
- (NSString *)title { return @"Filesystem Extension"; }
- (NSString *)iconSymbolName { return @"externaldrive.fill.badge.plus"; }
- (NSString *)headingText { return @"Allow filesystem monitoring"; }
- (NSString *)blurbText {
    return @"macOS will ask you to allow Greywatch's filesystem-monitoring extension. Click "
            "below and approve the prompt — or open System Settings and toggle Greywatch on.";
}
- (NSString *)buttonText { return @"Allow Filesystem Extension"; }
- (NSString *)extensionID { return kESFBundleID; }
- (NSString *)stepName { return @"esf"; }
- (NSString *)replaceHeading { return @"Updating the filesystem extension"; }
- (NSString *)failureText {
    return @"Couldn't install the filesystem extension. You can finish setup from the app.";
}
@end

// 2c. Grant Full Disk Access to the ES extension. Unlike a system extension,
// FDA has no OS approval prompt — the user toggles it in System Settings — so
// this pane deep-links there and polls the extension (over XPC, via
// `--install-check esf-fda`) until its ES client comes up. Skippable: FDA can be
// granted later from the app, which re-prompts.
@interface GrantFDAPane : SetupPane @end
@implementation GrantFDAPane {
    NSTimer *_poll;
}
- (NSString *)title { return @"Full Disk Access"; }
- (NSString *)iconSymbolName { return @"lock.doc.fill"; }
- (NSString *)headingText { return @"Allow full disk access"; }
- (NSString *)blurbText {
    return @"Filesystem monitoring needs Full Disk Access. Click below and turn on "
            "“Greywatch Filesystem Monitor” — it starts automatically once enabled.";
}
- (NSString *)buttonText { return @"Open Full Disk Access"; }
- (void)willEnterPane:(InstallerSectionDirection)dir {
    [super willEnterPane:dir];
    if (dir != InstallerDirectionForward) return;
    [self setBusy:YES];
    self.busyHint.stringValue = @"Checking Full Disk Access…"; // no prompt comes here
    // An extension that this session just put in place of the old one may not
    // answer yet, and with a kept grant its client comes up a moment later.
    // Ask a few times before the pane tells a user who has the grant to give
    // it again. A first install has no grant, so one check is enough there.
    [self checkOnEntry:gEsfReplaced ? 4 : 1];
}
- (void)checkOnEntry:(int)tries {
    runStep(@[ @"--install-check", @"esf-fda" ], ^(int code) {
        if (code == 0) {
            [self setBusy:NO];
            [self advance]; // already granted (re-run installer, or an upgrade)
        } else if (tries > 1) {
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.0 * NSEC_PER_SEC)),
                           dispatch_get_main_queue(), ^{ [self checkOnEntry:tries - 1]; });
        } else {
            [self setBusy:NO];
            [self setNextEnabled:YES]; // let the user skip and finish from the app
        }
    });
}
- (void)onAction:(id)sender {
    [self showError:@""];
    openFullDiskAccessSettings();
    self.busyHint.stringValue = @"Enable Greywatch Filesystem Monitor in the list — "
                                @"this continues automatically once it's on.";
    self.busyHint.hidden = NO;
    [self.spinner startAnimation:nil];
    if (_poll) return;
    _poll = [NSTimer scheduledTimerWithTimeInterval:2.0 repeats:YES block:^(NSTimer *t) {
        runStep(@[ @"--install-check", @"esf-fda" ], ^(int code) {
            if (code != 0) return;
            [t invalidate];
            self->_poll = nil;
            [self.spinner stopAnimation:nil];
            self.busyHint.hidden = YES;
            [self advance];
        });
    }];
}
@end

// 3. Add the proxy configuration.
@interface ApproveProxyPane : SetupPane @end
@implementation ApproveProxyPane
- (NSString *)title { return @"Proxy Configuration"; }
- (NSString *)iconSymbolName { return @"network"; }
- (NSString *)headingText { return @"Add the proxy configuration"; }
- (NSString *)blurbText {
    return @"macOS will ask permission to add Greywatch's proxy configuration. Click "
            "below and allow it.";
}
- (NSString *)buttonText { return @"Add Proxy Configuration"; }
- (void)willEnterPane:(InstallerSectionDirection)dir {
    [super willEnterPane:dir];
    if (dir != InstallerDirectionForward) return;
    [self setBusy:YES];
    runStep(@[ @"--install-check", @"proxy" ], ^(int code) {
        [self setBusy:NO];
        if (code == 0) { [self advance]; }
    });
}
- (void)onAction:(id)sender {
    [self showError:@""];
    [self setBusy:YES];
    runStep(@[ @"--install-step", @"proxy" ], ^(int code) {
        [self setBusy:NO];
        if (code == 0) {
            [self advance];
        } else if (code == 2) {
            self.actionButton.title = @"Try Again";
            [self showError:@"Permission was denied. Click Try Again and choose Allow."];
        } else {
            [self showError:@"Couldn't add the proxy configuration. You can finish setup from the app."];
            [self setNextEnabled:YES];
        }
    });
}
@end

// 4. Trust the MITM CA (Touch ID).
@interface TrustCertPane : SetupPane @end
@implementation TrustCertPane
- (NSString *)title { return @"Certificate"; }
- (NSString *)iconSymbolName { return @"lock.shield.fill"; }
- (NSString *)headingText { return @"Trust the inspection certificate"; }
- (NSString *)blurbText {
    return @"Greywatch inspects HTTPS using a local certificate. Click below and "
            "approve with Touch ID to trust it.";
}
- (NSString *)buttonText { return @"Trust Certificate"; }
- (void)willEnterPane:(InstallerSectionDirection)dir {
    [super willEnterPane:dir];
    if (dir != InstallerDirectionForward) return;
    [self setBusy:YES];
    runStep(@[ @"--install-check", @"ca" ], ^(int code) {
        [self setBusy:NO];
        if (code == 0) { [self advance]; }
    });
}
- (void)onAction:(id)sender {
    [self showError:@""];
    [self setBusy:YES];
    runStep(@[ @"--install-step", @"ca" ], ^(int code) {
        [self setBusy:NO];
        if (code == 0) {
            [self advance];
        } else if (code == 2) {
            self.actionButton.title = @"Try Again";
            [self showError:@"The trust prompt was cancelled. Click Try Again."];
        } else {
            [self showError:@"Couldn't trust the certificate. You can finish setup from the app."];
            [self setNextEnabled:YES];
        }
    });
}
@end

// 5. Final: launch the app.
@interface FinalPane : SetupPane @end
@implementation FinalPane
- (NSString *)title { return @"Done"; }
- (NSString *)iconSymbolName { return @"checkmark.seal.fill"; }
- (NSString *)headingText { return @"Setup complete"; }
- (NSString *)blurbText { return @"Greywatch is opening. You can close the installer."; }
- (void)willEnterPane:(InstallerSectionDirection)dir {
    [super willEnterPane:dir];
    if (dir != InstallerDirectionForward) return;
    [self launchApp];
    [self setNextEnabled:YES];
    [self setPreviousEnabled:NO];
}
- (void)launchApp {
    NSString *waitArg = [NSString stringWithFormat:@"--wait-for-installer=%d", getpid()];
    NSWorkspaceOpenConfiguration *conf = [NSWorkspaceOpenConfiguration configuration];
    conf.arguments = @[ waitArg ];
    conf.activates = NO;
    [NSWorkspace.sharedWorkspace openApplicationAtURL:[NSURL fileURLWithPath:kAppPath]
                                        configuration:conf
                                    completionHandler:nil];
}
@end

#pragma mark - section (bundle principal class)

@interface SetupSection : InstallerSection @end
@implementation SetupSection {
    HeadsUpPane *_headsUp;
    ApproveSysexPane *_sysex;
    ApproveEndpointSecurityPane *_esf;
    GrantFDAPane *_fda;
    ApproveProxyPane *_proxy;
    TrustCertPane *_cert;
    FinalPane *_final;
}

- (InstallerPane *)firstPane {
    if (_headsUp) return _headsUp;
    _headsUp = [[HeadsUpPane alloc] initWithSection:self];
    _sysex = [[ApproveSysexPane alloc] initWithSection:self];
    _esf = [[ApproveEndpointSecurityPane alloc] initWithSection:self];
    _fda = [[GrantFDAPane alloc] initWithSection:self];
    _proxy = [[ApproveProxyPane alloc] initWithSection:self];
    _cert = [[TrustCertPane alloc] initWithSection:self];
    _final = [[FinalPane alloc] initWithSection:self];

    _headsUp.nextPane = _sysex;
    _sysex.nextPane = _esf;
    _esf.nextPane = _fda;
    _fda.nextPane = _proxy;
    _proxy.nextPane = _cert;
    _cert.nextPane = _final;
    return _headsUp;
}

@end
