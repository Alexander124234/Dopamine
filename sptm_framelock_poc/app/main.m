#import <UIKit/UIKit.h>
#import <Foundation/Foundation.h>
#import <sys/sysctl.h>
#include <errno.h>
#include <sys/time.h>
#include <time.h>
#include <pthread.h>
#include <fcntl.h>
#include <unistd.h>
#include <stdatomic.h>
#import "sptm_framelock_poc.h"
#if SPTM_POC_TERMINUS
#import "krw.h"
#endif

static void (^gFLUILogHandler)(NSString *line) = nil;

static _Atomic int gFLAppMainHeld = 0;
static _Atomic int gFLAppMainRelease = 0;

void fl_app_hold_main_thread(void)
{
    atomic_store_explicit(&gFLAppMainHeld, 0, memory_order_release);
    atomic_store_explicit(&gFLAppMainRelease, 0, memory_order_release);
    dispatch_async(dispatch_get_main_queue(), ^{
        atomic_store_explicit(&gFLAppMainHeld, 1, memory_order_release);
        while (!atomic_load_explicit(&gFLAppMainRelease,
                                     memory_order_acquire)) {
            __asm__ volatile("yield" ::: "memory");
        }
    });
    for (int i = 0; i < 10000; i++) {
        if (atomic_load_explicit(&gFLAppMainHeld, memory_order_acquire))
            return;
        usleep(1000);
    }
}

void fl_app_release_main_thread(void)
{
    atomic_store_explicit(&gFLAppMainRelease, 1, memory_order_release);
}

static int gFLRunLogFd = -1;
static pthread_mutex_t gFLRunLogLock = PTHREAD_MUTEX_INITIALIZER;

static NSString *FLRunLogPath(void)
{
    NSString *docs = NSSearchPathForDirectoriesInDomains(
        NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
    if (!docs.length) return nil;
    return [docs stringByAppendingPathComponent:@"runlog.txt"];
}

static void FLRunLogReset(void)
{
    NSString *path = FLRunLogPath();
    if (!path.length) return;
    pthread_mutex_lock(&gFLRunLogLock);
    if (gFLRunLogFd >= 0) close(gFLRunLogFd);
    gFLRunLogFd = open(path.fileSystemRepresentation,
                      O_WRONLY | O_CREAT | O_TRUNC | O_APPEND, 0600);
    pthread_mutex_unlock(&gFLRunLogLock);
}

static void FLRunLogAppend(const char *text)
{
    struct timeval tv;
    gettimeofday(&tv, NULL);
    struct tm tmv;
    localtime_r(&tv.tv_sec, &tmv);
    char b[2048];
    int n = snprintf(b, sizeof(b), "%02d:%02d:%02d.%03d %s\n",
                     tmv.tm_hour, tmv.tm_min, tmv.tm_sec,
                     (int)(tv.tv_usec / 1000), text ? text : "");
    if (n <= 0) return;
    pthread_mutex_lock(&gFLRunLogLock);
    if (gFLRunLogFd < 0) {
        NSString *path = FLRunLogPath();
        if (path.length) {
            gFLRunLogFd = open(path.fileSystemRepresentation,
                               O_WRONLY | O_CREAT | O_APPEND, 0600);
        }
    }
    if (gFLRunLogFd >= 0) {
        size_t off = 0, total = (size_t)n < sizeof(b) ? (size_t)n : sizeof(b) - 1;
        while (off < total) {
            ssize_t w = write(gFLRunLogFd, b + off, total - off);
            if (w <= 0) break;
            off += (size_t)w;
        }
        (void)fsync(gFLRunLogFd);
        (void)fcntl(gFLRunLogFd, F_FULLFSYNC, 0);
    }
    pthread_mutex_unlock(&gFLRunLogLock);
}

static void FLUILogCallback(const char *msg)
{
    NSString *line = [NSString stringWithUTF8String:(msg ? msg : "")] ?: @"";
    FLRunLogAppend(line.UTF8String ?: "");
    NSLog(@"(sptm-poc) %{public}@", line);
    dispatch_async(dispatch_get_main_queue(), ^{
        if (gFLUILogHandler) gFLUILogHandler(line);
    });
}

static void FLUILog(NSString *line)
{
    FLUILogCallback(line.UTF8String ?: "");
}

static NSString *SysctlString(const char *name)
{
    char buf[128] = {0};
    size_t len = sizeof(buf) - 1;
    if (sysctlbyname(name, buf, &len, NULL, 0) != 0) return @"?";
    return [NSString stringWithUTF8String:buf] ?: @"?";
}

static void FLMarkTrace(const char *line)
{
    NSString *docs = NSSearchPathForDirectoriesInDomains(
        NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
    if (!docs.length) return;
    NSString *path = [docs stringByAppendingPathComponent:@"dmap-trace.txt"];
    int fd = open(path.fileSystemRepresentation,
                  O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) return;
    char b[256];
    int n = snprintf(b, sizeof(b), "%s\n", line ? line : "");
    if (n > 0) {
        (void)pwrite(fd, b, (size_t)n, 0);
        (void)ftruncate(fd, n);
        (void)fsync(fd);
        (void)fcntl(fd, F_FULLFSYNC, 0);
    }
    close(fd);
}

static NSString *PreviousDmapTrace(void)
{
    NSString *docs = NSSearchPathForDirectoriesInDomains(
        NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
    if (!docs.length) return @"(none)";
    NSString *p = [docs stringByAppendingPathComponent:@"dmap-trace.txt"];
    NSError *e = nil;
    NSString *s = [NSString stringWithContentsOfFile:p
                                             encoding:NSUTF8StringEncoding
                                                error:&e];
    return s.length ? s : @"(none)";
}

static NSString *PreviousRunLog(void)
{
    NSString *docs = NSSearchPathForDirectoriesInDomains(
        NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
    if (!docs.length) return @"(none)";
    NSString *p = [docs stringByAppendingPathComponent:@"runlog.txt"];
    NSError *e = nil;
    NSString *s = [NSString stringWithContentsOfFile:p
                                             encoding:NSUTF8StringEncoding
                                                error:&e];
    if (!s.length) return @"(none)";
    if (s.length > 6000) s = [s substringFromIndex:s.length - 6000];
    return s;
}

@interface FLViewController : UIViewController
@property (nonatomic, strong) UITextView *logView;
@property (nonatomic, strong) UIButton *runButton;
@property (nonatomic, strong) dispatch_queue_t worker;
@property (nonatomic, assign) BOOL running;
@end

@implementation FLViewController

- (void)viewDidLoad
{
    [super viewDidLoad];
    self.view.backgroundColor = UIColor.blackColor;
    self.worker = dispatch_queue_create("sptm.framelock.poc", DISPATCH_QUEUE_SERIAL);
    __weak FLViewController *weakSelf = self;
    gFLUILogHandler = ^(NSString *line) {
        [weakSelf appendLine:line];
    };

    self.logView = [UITextView new];
    self.logView.translatesAutoresizingMaskIntoConstraints = NO;
    self.logView.backgroundColor = UIColor.blackColor;
    self.logView.textColor = UIColor.whiteColor;
    self.logView.font = [UIFont monospacedSystemFontOfSize:11 weight:UIFontWeightRegular];
    self.logView.editable = NO;
    self.logView.alwaysBounceVertical = YES;
    self.logView.text = [NSString stringWithFormat:
        @"SPTM Frame-Lock PoC v1.11%@\n%@ / %@\n\nTap RUN to start 30s race stress.\n",
#if SPTM_POC_TERMINUS
        @" (Terminus)",
#else
        @"",
#endif
        SysctlString("hw.machine"), SysctlString("kern.osversion")];
    self.logView.text = [self.logView.text stringByAppendingFormat:
        @"\nLast dmap trace:\n%@\n", PreviousDmapTrace()];
    self.logView.text = [self.logView.text stringByAppendingFormat:
        @"\nLast runlog:\n%@\n", PreviousRunLog()];

    self.runButton = [UIButton buttonWithType:UIButtonTypeSystem];
    self.runButton.translatesAutoresizingMaskIntoConstraints = NO;
    self.runButton.backgroundColor = UIColor.whiteColor;
    self.runButton.tintColor = UIColor.blackColor;
    self.runButton.titleLabel.font = [UIFont monospacedSystemFontOfSize:14 weight:UIFontWeightSemibold];
    [self.runButton setTitle:@"RUN FRAMELOCK POC" forState:UIControlStateNormal];
    [self.runButton addTarget:self action:@selector(runPoc) forControlEvents:UIControlEventTouchUpInside];

    [self.view addSubview:self.logView];
    [self.view addSubview:self.runButton];
    UILayoutGuide *safe = self.view.safeAreaLayoutGuide;
    [NSLayoutConstraint activateConstraints:@[
        [self.logView.topAnchor constraintEqualToAnchor:safe.topAnchor],
        [self.logView.leadingAnchor constraintEqualToAnchor:safe.leadingAnchor constant:10],
        [self.logView.trailingAnchor constraintEqualToAnchor:safe.trailingAnchor constant:-10],
        [self.logView.bottomAnchor constraintEqualToAnchor:self.runButton.topAnchor constant:-8],
        [self.runButton.leadingAnchor constraintEqualToAnchor:self.logView.leadingAnchor],
        [self.runButton.trailingAnchor constraintEqualToAnchor:self.logView.trailingAnchor],
        [self.runButton.bottomAnchor constraintEqualToAnchor:safe.bottomAnchor constant:-8],
        [self.runButton.heightAnchor constraintEqualToConstant:46],
    ]];
}

- (void)appendLine:(NSString *)line
{
    if (!line.length) return;
    dispatch_async(dispatch_get_main_queue(), ^{
        self.logView.text = [self.logView.text stringByAppendingFormat:@"%@\n", line];
        [self.logView scrollRangeToVisible:NSMakeRange(self.logView.text.length, 0)];
    });
}

- (void)runPoc
{
    if (self.running) return;
    self.running = YES;
    self.runButton.enabled = NO;
    [self.runButton setTitle:@"RUNNING..." forState:UIControlStateNormal];
    [self appendLine:@"\n=== starting framelock PoC ==="];

    dispatch_async(self.worker, ^{
        FLMarkTrace("stage=v1.11-before-terminus-init");
        FLRunLogReset();
        dispatch_async(dispatch_get_main_queue(), ^{
            [UIApplication sharedApplication].idleTimerDisabled = YES;
        });
        FLUILog([NSString stringWithFormat:
            @"=== SPTMPoc v1.11 built %s %s starting ===",
            __DATE__, __TIME__]);
#if SPTM_POC_TERMINUS
#ifdef SPTM_FRAMELOCK_USE_HELPERS
        // Fork helper pmaps BEFORE Terminus opens its carrier descriptors so
        // the children never inherit the active socket carrier.
        errno = 0;
        int helper_rc = sptm_framelock_poc_prepare_helpers();
        int helper_errno = errno;
        FLUILog([NSString stringWithFormat:@"helper prepare: rc=%d errno=%d (posix_spawn)",
                 helper_rc, helper_errno]);
        if (helper_rc != 0) {
            FLUILog([NSString stringWithFormat:
                @"=== aborted: helper prepare failed (stage rc=%d errno=%d); "
                @"not starting Terminus or race ===",
                helper_rc, helper_errno]);
            sptm_framelock_poc_cleanup_helpers();
            dispatch_async(dispatch_get_main_queue(), ^{
                self.running = NO;
                self.runButton.enabled = YES;
                [self.runButton setTitle:@"RUN FRAMELOCK POC"
                                 forState:UIControlStateNormal];
            });
            return;
        }
#endif
        FLUILog(@"initializing Terminus kernel R/W...");
        krw_log_block_t logger = ^(NSString *line) {
            if (line.length) FLUILog(line);
        };
        int status = krw_init(logger);
        if (status != KRWStatusOK) {
            char mark[160];
            snprintf(mark, sizeof(mark),
                     "stage=v1.11-terminus-init-failed rc=%d", status);
            FLMarkTrace(mark);
            NSString *err = krw_last_error();
            FLUILog([NSString stringWithFormat:@"Terminus init failed (%d): %@",
                     status, err ?: @"unknown"]);
            sptm_framelock_poc_cleanup_helpers();
            dispatch_async(dispatch_get_main_queue(), ^{
                self.running = NO;
                self.runButton.enabled = YES;
                [self.runButton setTitle:@"RUN FRAMELOCK POC" forState:UIControlStateNormal];
            });
            return;
        }
        FLMarkTrace("stage=v1.11-after-terminus-init");
        KRWInfo info = krw_info();
        FLUILog([NSString stringWithFormat:@"Terminus ready: slide=0x%llx base=0x%llx",
                 info.kernelSlide, info.kernelBase]);
#endif
        int anomalies = sptm_framelock_poc_run(FLUILogCallback, 30);
        sptm_framelock_poc_cleanup_helpers();
#if SPTM_POC_TERMINUS
        if (krw_is_ready()) {
            krw_deinit();
            FLUILog(@"Terminus stopped");
        } else {
            FLUILog(@"Terminus already stopped");
        }
#endif
        dispatch_async(dispatch_get_main_queue(), ^{
            [UIApplication sharedApplication].idleTimerDisabled = NO;
            self.running = NO;
            self.runButton.enabled = YES;
            [self.runButton setTitle:@"RUN FRAMELOCK POC" forState:UIControlStateNormal];
            [self appendLine:[NSString stringWithFormat:@"=== finished, anomalies=%d ===", anomalies]];
        });
    });
}

@end

@interface FLAppDelegate : UIResponder <UIApplicationDelegate>
@property (nonatomic, strong) UIWindow *window;
@end
@implementation FLAppDelegate
@end

@interface FLSceneDelegate : UIResponder <UIWindowSceneDelegate>
@property (nonatomic, strong) UIWindow *window;
@end
@implementation FLSceneDelegate
- (void)scene:(UIScene *)scene willConnectToSession:(UISceneSession *)session
      options:(UISceneConnectionOptions *)connectionOptions
{
    if (![scene isKindOfClass:UIWindowScene.class]) return;
    self.window = [[UIWindow alloc] initWithWindowScene:(UIWindowScene *)scene];
    self.window.rootViewController = [FLViewController new];
    [self.window makeKeyAndVisible];
}
@end

int main(int argc, char *argv[])
{
    if (argc >= 4 && strcmp(argv[1], "--sptm-helper") == 0) {
        return sptm_framelock_poc_helper_child(argv[2], atoi(argv[3]));
    }
    @autoreleasepool {
        return UIApplicationMain(argc, argv, nil, NSStringFromClass(FLAppDelegate.class));
    }
}
