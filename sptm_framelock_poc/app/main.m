#import <UIKit/UIKit.h>
#import <Foundation/Foundation.h>
#import <sys/sysctl.h>
#include <errno.h>
#import "sptm_framelock_poc.h"
#if SPTM_POC_TERMINUS
#import "krw.h"
#endif

static void (^gFLUILogHandler)(NSString *line) = nil;

static void FLUILogCallback(const char *msg)
{
    NSString *line = [NSString stringWithUTF8String:(msg ? msg : "")] ?: @"";
    NSLog(@"(sptm-poc) %@", line);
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
        @"SPTM Frame-Lock PoC v20%@\n%@ / %@\n\nTap RUN to start 30s race stress.\n",
#if SPTM_POC_TERMINUS
        @" (Terminus)",
#else
        @"",
#endif
        SysctlString("hw.machine"), SysctlString("kern.osversion")];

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
#if SPTM_POC_TERMINUS
        FLUILog(@"initializing Terminus kernel R/W...");
        krw_log_block_t logger = ^(NSString *line) {
            if (line.length) FLUILog(line);
        };
        int status = krw_init(logger);
        if (status != KRWStatusOK) {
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
    @autoreleasepool {
        return UIApplicationMain(argc, argv, nil, NSStringFromClass(FLAppDelegate.class));
    }
}
