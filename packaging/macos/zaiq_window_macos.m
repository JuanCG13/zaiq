/*
 * ZaiQ (macOS) — Ultra-thin (~55 KB) native Cocoa + WKWebView shell for ZaiQ Desktop.
 *
 * Build Universal 2 directly with Apple clang (zero Electron, zero Node, zero Rust):
 *   clang -O2 -fobjc-arc -Wall -Wextra -Werror \
 *         -arch arm64 -arch x86_64 -mmacosx-version-min=12.0 \
 *         -framework Cocoa -framework WebKit zaiq_window_macos.m -o ZaiQ
 */
#import <Cocoa/Cocoa.h>
#import <WebKit/WebKit.h>

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

static uint16_t g_launch_port = 0;

static bool hasControlChars(NSString *s) {
    if (!s) return true;
    NSUInteger len = s.length;
    for (NSUInteger i = 0; i < len; i++) {
        unichar ch = [s characterAtIndex:i];
        if (ch < 0x20 || ch == 0x7f) return true;
    }
    return false;
}

static bool parseLoopbackHTTP(NSURL *url, uint16_t *portOut) {
    if (!url || !url.absoluteString || hasControlChars(url.absoluteString)) return false;
    if (url.user != nil || url.password != nil) return false;
    NSString *scheme = url.scheme.lowercaseString;
    NSString *host = url.host.lowercaseString;
    NSNumber *portNum = url.port;
    if (![scheme isEqualToString:@"http"] || ![host isEqualToString:@"127.0.0.1"] || !portNum) return false;
    int p = portNum.intValue;
    if (p <= 0 || p > 65535) return false;
    if (portOut) *portOut = (uint16_t)p;
    return true;
}

static bool isAllowedInAppURL(NSURL *url) {
    uint16_t p = 0;
    if (!parseLoopbackHTTP(url, &p)) return false;
    return g_launch_port != 0 && p == g_launch_port;
}

static bool isExternalWeb(NSURL *url) {
    if (!url || !url.absoluteString || hasControlChars(url.absoluteString)) return false;
    if (parseLoopbackHTTP(url, NULL)) return false;
    NSString *scheme = url.scheme.lowercaseString;
    return [scheme isEqualToString:@"https"] || [scheme isEqualToString:@"http"];
}

@interface ZaiQAppDelegate : NSObject <NSApplicationDelegate, NSWindowDelegate, WKNavigationDelegate, WKUIDelegate>
@property (nonatomic, strong) NSWindow *window;
@property (nonatomic, strong) WKWebView *webView;
@property (nonatomic, copy) NSString *launchURL;
@property (nonatomic, assign) pid_t daemonPid;
@end

@implementation ZaiQAppDelegate

- (instancetype)initWithLaunchURL:(NSString *)url {
    self = [super init];
    if (self) {
        _launchURL = [url copy];
        _daemonPid = -1;
    }
    return self;
}

- (BOOL)spawnBundledDaemon {
    NSString *binDir = [[[NSBundle mainBundle] executablePath] stringByDeletingLastPathComponent];
    NSString *zaiqBin = [binDir stringByAppendingPathComponent:@"zaiq-engine"];
    if (![[NSFileManager defaultManager] isExecutableFileAtPath:zaiqBin]) {
        zaiqBin = @"/usr/local/bin/zaiq";
    }
    if (![[NSFileManager defaultManager] isExecutableFileAtPath:zaiqBin]) {
        zaiqBin = [NSHomeDirectory() stringByAppendingPathComponent:@".local/bin/zaiq"];
    }
    if (![[NSFileManager defaultManager] isExecutableFileAtPath:zaiqBin]) {
        return NO;
    }

    /* Finder launches .app bundles with CWD=/ (sealed read-only root on macOS); default safely to $HOME. */
    char cwdbuf[PATH_MAX] = {0};
    bool cwdIsRoot = (!getcwd(cwdbuf, sizeof(cwdbuf)) || strcmp(cwdbuf, "/") == 0);
    NSString *homeDir = NSHomeDirectory();
    const char *homeC = (homeDir.length > 0) ? homeDir.fileSystemRepresentation : NULL;

    int p[2];
    if (pipe(p) != 0) return NO;
    (void)fcntl(p[0], F_SETFD, FD_CLOEXEC);
    (void)fcntl(p[1], F_SETFD, FD_CLOEXEC);

    const char *exe = zaiqBin.fileSystemRepresentation;
    pid_t pid = fork();
    if (pid < 0) { close(p[0]); close(p[1]); return NO; }
    if (pid == 0) {
        int rdn = open("/dev/null", O_RDONLY);
        if (rdn >= 0) {
            if (rdn != STDIN_FILENO) (void)dup2(rdn, STDIN_FILENO);
            if (rdn > 2) close(rdn);
        }
        if (p[1] != STDOUT_FILENO) {
            (void)dup2(p[1], STDOUT_FILENO);
            close(p[1]);
        }
        (void)fcntl(STDOUT_FILENO, F_SETFD, 0);
        if (p[0] != STDOUT_FILENO && p[0] != STDIN_FILENO) close(p[0]);
        long max_fd = sysconf(_SC_OPEN_MAX);
        if (max_fd < 0 || max_fd > 4096) max_fd = 4096;
        for (int fd = 3; fd < (int)max_fd; fd++) close(fd);

        char *argv[8];
        int ac = 0;
        argv[ac++] = (char *)exe;
        argv[ac++] = "app";
        argv[ac++] = "--no-open";
        if (cwdIsRoot && homeC && homeC[0] == '/') {
            argv[ac++] = "--cwd";
            argv[ac++] = (char *)homeC;
        }
        argv[ac] = NULL;
        execv(exe, argv);
        _exit(127);
    }
    close(p[1]);
    self.daemonPid = pid;

    char buf[4096];
    size_t used = 0;
    NSString *found = nil;
    for (int tries = 0; tries < 80 && !found; tries++) {
        struct pollfd pfd = { .fd = p[0], .events = POLLIN };
        if (poll(&pfd, 1, 100) <= 0) continue;
        ssize_t r = read(p[0], buf + used, sizeof(buf) - 1u - used);
        if (r <= 0) break;
        used += (size_t)r;
        buf[used] = '\0';
        const char *m = strstr(buf, "Open: http://127.0.0.1:");
        if (m) {
            m += 6;
            const char *nl = strpbrk(m, "\r\n");
            if (nl) {
                NSString *cand = [[NSString alloc] initWithBytes:m length:(NSUInteger)(nl - m) encoding:NSUTF8StringEncoding];
                uint16_t lp = 0;
                if (cand && parseLoopbackHTTP([NSURL URLWithString:cand], &lp)) {
                    g_launch_port = lp;
                    found = cand;
                }
            }
        }
    }
    close(p[0]);
    if (!found) {
        [self stopDaemon];
        return NO;
    }
    self.launchURL = found;
    return YES;
}

- (void)stopDaemon {
    if (self.daemonPid > 0) {
        (void)kill(self.daemonPid, SIGTERM);
        for (int i = 0; i < 40; i++) {
            int st = 0;
            if (waitpid(self.daemonPid, &st, WNOHANG) == self.daemonPid) {
                self.daemonPid = -1;
                return;
            }
            struct pollfd dummy = { .fd = -1, .events = 0 };
            (void)poll(&dummy, 0, 25);
        }
        (void)kill(self.daemonPid, SIGKILL);
        int st = 0;
        while (waitpid(self.daemonPid, &st, 0) < 0 && errno == EINTR) {}
        self.daemonPid = -1;
    }
}

- (void)buildMainMenu {
    NSMenu *mainMenu = [[NSMenu alloc] init];

    /* App Menu */
    NSMenuItem *appItem = [[NSMenuItem alloc] init];
    NSMenu *appMenu = [[NSMenu alloc] initWithTitle:@"ZaiQ"];
    [appMenu addItemWithTitle:@"Hide ZaiQ" action:@selector(hide:) keyEquivalent:@"h"];
    [appMenu addItem:[NSMenuItem separatorItem]];
    [appMenu addItemWithTitle:@"Quit ZaiQ" action:@selector(terminate:) keyEquivalent:@"q"];
    appItem.submenu = appMenu;
    [mainMenu addItem:appItem];

    /* Edit Menu — required for Cmd+C/V/X/A/Z in WKWebView */
    NSMenuItem *editItem = [[NSMenuItem alloc] init];
    NSMenu *editMenu = [[NSMenu alloc] initWithTitle:@"Edit"];
    [editMenu addItemWithTitle:@"Undo" action:@selector(undo:) keyEquivalent:@"z"];
    [editMenu addItemWithTitle:@"Redo" action:@selector(redo:) keyEquivalent:@"Z"];
    [editMenu addItem:[NSMenuItem separatorItem]];
    [editMenu addItemWithTitle:@"Cut" action:@selector(cut:) keyEquivalent:@"x"];
    [editMenu addItemWithTitle:@"Copy" action:@selector(copy:) keyEquivalent:@"c"];
    [editMenu addItemWithTitle:@"Paste" action:@selector(paste:) keyEquivalent:@"v"];
    [editMenu addItemWithTitle:@"Select All" action:@selector(selectAll:) keyEquivalent:@"a"];
    editItem.submenu = editMenu;
    [mainMenu addItem:editItem];

    /* View Menu */
    NSMenuItem *viewItem = [[NSMenuItem alloc] init];
    NSMenu *viewMenu = [[NSMenu alloc] initWithTitle:@"View"];
    [viewMenu addItemWithTitle:@"Reload" action:@selector(reloadWebView:) keyEquivalent:@"r"];
    viewItem.submenu = viewMenu;
    [mainMenu addItem:viewItem];

    /* Window Menu */
    NSMenuItem *winItem = [[NSMenuItem alloc] init];
    NSMenu *winMenu = [[NSMenu alloc] initWithTitle:@"Window"];
    [winMenu addItemWithTitle:@"Minimize" action:@selector(performMiniaturize:) keyEquivalent:@"m"];
    [winMenu addItemWithTitle:@"Close Window" action:@selector(performClose:) keyEquivalent:@"w"];
    winItem.submenu = winMenu;
    [mainMenu addItem:winItem];

    [NSApp setMainMenu:mainMenu];
}

- (void)reloadWebView:(id)sender {
    (void)sender;
    [self.webView reload];
}

- (void)applicationDidFinishLaunching:(NSNotification *)notification {
    (void)notification;
    NSApp.appearance = [NSAppearance appearanceNamed:NSAppearanceNameDarkAqua];
    [self buildMainMenu];

    if (!self.launchURL.length && ![self spawnBundledDaemon]) {
        NSAlert *alert = [[NSAlert alloc] init];
        alert.messageText = @"Failed to start ZaiQ engine";
        alert.informativeText = @"Could not launch the bundled zaiq binary on loopback.";
        [alert runModal];
        [NSApp terminate:nil];
        return;
    }

    NSColor *obsidian = [NSColor colorWithSRGBRed:9.0/255.0 green:10.0/255.0 blue:12.0/255.0 alpha:1.0];
    NSRect frame = NSMakeRect(0, 0, 1360, 860);
    NSWindowStyleMask style = NSWindowStyleMaskTitled | NSWindowStyleMaskClosable |
                              NSWindowStyleMaskMiniaturizable | NSWindowStyleMaskResizable;
    self.window = [[NSWindow alloc] initWithContentRect:frame styleMask:style backing:NSBackingStoreBuffered defer:NO];
    self.window.title = @"ZaiQ Desktop";
    self.window.backgroundColor = obsidian;
    self.window.titlebarAppearsTransparent = YES;
    self.window.delegate = self;
    [self.window center];
    [self.window setFrameAutosaveName:@"ZaiQDesktopMainWindow"];

    WKWebViewConfiguration *cfg = [[WKWebViewConfiguration alloc] init];
    cfg.websiteDataStore = [WKWebsiteDataStore nonPersistentDataStore];
    self.webView = [[WKWebView alloc] initWithFrame:self.window.contentView.bounds configuration:cfg];
    self.webView.autoresizingMask = NSViewWidthSizable | NSViewHeightSizable;
    self.webView.navigationDelegate = self;
    self.webView.UIDelegate = self;
    [self.webView setValue:@NO forKey:@"drawsBackground"];

    [self.window.contentView addSubview:self.webView];
    NSURL *url = [NSURL URLWithString:self.launchURL];
    if (url && isAllowedInAppURL(url)) {
        [self.webView loadRequest:[NSURLRequest requestWithURL:url]];
    }

    [self.window makeKeyAndOrderFront:nil];
#if defined(__MAC_OS_X_VERSION_MAX_ALLOWED) && __MAC_OS_X_VERSION_MAX_ALLOWED >= 140000
    if (@available(macOS 14.0, *)) {
        [NSApp activate];
    } else {
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
        [NSApp activateIgnoringOtherApps:YES];
#pragma clang diagnostic pop
    }
#else
    [NSApp activateIgnoringOtherApps:YES];
#endif
}

- (BOOL)applicationShouldTerminateAfterLastWindowClosed:(NSApplication *)sender {
    (void)sender;
    return YES;
}

- (BOOL)applicationShouldHandleReopen:(NSApplication *)sender hasVisibleWindows:(BOOL)flag {
    (void)sender;
    if (!flag && self.window) {
        [self.window makeKeyAndOrderFront:nil];
    }
    return YES;
}

- (void)applicationWillTerminate:(NSNotification *)notification {
    (void)notification;
    [self stopDaemon];
}

/* Route external http(s) links to default macOS browser; keep same-port loopback inside WKWebView */
- (void)webView:(WKWebView *)webView decidePolicyForNavigationAction:(WKNavigationAction *)action
decisionHandler:(void (^)(WKNavigationActionPolicy))decisionHandler {
    (void)webView;
    NSURL *url = action.request.URL;
    if (isAllowedInAppURL(url) || [url.absoluteString isEqualToString:@"about:blank"]) {
        decisionHandler(WKNavigationActionPolicyAllow);
        return;
    }
    if (isExternalWeb(url)) {
        [[NSWorkspace sharedWorkspace] openURL:url];
    }
    decisionHandler(WKNavigationActionPolicyCancel);
}

- (WKWebView *)webView:(WKWebView *)webView createWebViewWithConfiguration:(WKWebViewConfiguration *)configuration
   forNavigationAction:(WKNavigationAction *)navigationAction windowFeatures:(WKWindowFeatures *)windowFeatures {
    (void)webView; (void)configuration; (void)windowFeatures;
    NSURL *url = navigationAction.request.URL;
    if (isExternalWeb(url)) {
        [[NSWorkspace sharedWorkspace] openURL:url];
    }
    return nil;
}

/* Enable native <input type="file"> image attachment picker inside WKWebView */
- (void)webView:(WKWebView *)webView runOpenPanelWithParameters:(WKOpenPanelParameters *)parameters
initiatedByFrame:(WKFrameInfo *)frame completionHandler:(void (^)(NSArray<NSURL *> * _Nullable))completionHandler {
    (void)webView; (void)frame;
    NSOpenPanel *panel = [NSOpenPanel openPanel];
    panel.allowsMultipleSelection = parameters.allowsMultipleSelection;
    panel.canChooseDirectories = parameters.allowsDirectories;
    panel.canChooseFiles = YES;
    [panel beginSheetModalForWindow:self.window completionHandler:^(NSModalResponse resp) {
        if (resp == NSModalResponseOK) completionHandler(panel.URLs);
        else completionHandler(nil);
    }];
}

@end

int main(int argc, const char *argv[]) {
    @autoreleasepool {
        NSString *launchURL = nil;
        for (int i = 1; i < argc; i++) {
            if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
                puts("usage: ZaiQ [--url-stdin]");
                return 0;
            } else if (strcmp(argv[i], "--url-stdin") == 0) {
                char buf[512];
                if (!fgets(buf, sizeof(buf), stdin)) return 2;
                size_t len = strlen(buf);
                while (len > 0 && (buf[len - 1u] == '\n' || buf[len - 1u] == '\r' || buf[len - 1u] == ' ')) {
                    buf[--len] = '\0';
                }
                NSString *cand = [NSString stringWithUTF8String:buf];
                uint16_t lp = 0;
                if (!cand || !parseLoopbackHTTP([NSURL URLWithString:cand], &lp)) return 2;
                g_launch_port = lp;
                launchURL = cand;
            }
        }
        NSApplication *app = [NSApplication sharedApplication];
        [app setActivationPolicy:NSApplicationActivationPolicyRegular];
        /* NSApplication.delegate is weak; objc_precise_lifetime keeps delegate alive across [app run] under -O2 ARC. */
        __attribute__((objc_precise_lifetime)) ZaiQAppDelegate *delegate = [[ZaiQAppDelegate alloc] initWithLaunchURL:launchURL];
        app.delegate = delegate;
        [app run];
        (void)delegate;
    }
    return 0;
}
