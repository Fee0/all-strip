#import <Foundation/Foundation.h>
#import <objc/runtime.h>

@interface Greeter : NSObject
@property(nonatomic, copy) NSString *name;
- (NSString *)greet;
@end

@implementation Greeter
- (NSString *)greet { return [NSString stringWithFormat:@"hi %@", self.name]; }
@end

@interface Greeter (Loud)
- (NSString *)shout;
@end

@implementation Greeter (Loud)
- (NSString *)shout { return [[self greet] uppercaseString]; }
@end

int main(void) {
    @autoreleasepool {
        // Class and selector names are looked up at run time.
        Class c = NSClassFromString(@"Greeter");
        Greeter *g = [[c alloc] init];
        g.name = @"objc";
        SEL s = NSSelectorFromString(@"shout");
        printf("%s %s %d %s\n", class_getName([g class]), [[g greet] UTF8String],
               [g respondsToSelector:s], [[g performSelector:s] UTF8String]);
        @try { @throw [NSException exceptionWithName:@"E" reason:@"r" userInfo:nil]; }
        @catch (NSException *e) { printf("caught %s\n", [e.name UTF8String]); }
    }
    return 0;
}
