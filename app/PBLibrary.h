// PBLibrary.h: the photo library as the portal sees it (DESIGN.md section 5). ALAssetsLibrary lives here and
// nowhere else. Methods marked "any thread" are safe from connection threads; they may block waiting on main or on
// the private asset queue, but never call them ON main except where noted.
#import <Foundation/Foundation.h>
#import <CoreGraphics/CoreGraphics.h>

typedef NS_ENUM(NSInteger, PBAccess) {
	PBAccessUnknown = 0,   // not asked yet / still asking
	PBAccessAllowed,
	PBAccessDenied         // denied or restricted
};

extern NSString *const PBLibraryChangedNotification;   // main; after a new index is published (version bumped)
extern NSString *const PBLibraryAccessChangedNotification; // main

@interface PBItem : NSObject
@property (nonatomic, readonly, copy) NSString *itemId;     // the asset URL's id= UUID, uppercase, 36 chars
@property (nonatomic, readonly, copy) NSString *filename;   // "IMG_0001.JPG" (rep.filename), never empty
@property (nonatomic, readonly) BOOL isVideo;
@property (nonatomic, readonly, strong) NSDate *date;       // ALAssetPropertyDate (else file mtime, else now)
@property (nonatomic, readonly) CGSize pixelSize;           // display orientation (w/h swapped for 90/270)
@property (nonatomic, readonly) long long byteSize;         // original size, 0 if unknown
@property (nonatomic, readonly) double duration;            // seconds, videos only
@property (nonatomic, readonly, strong) NSURL *assetURL;
- (NSDictionary *)jsonObject;   // {"name","type","date"(ms),"w","h","size","rev","dur"?} (DESIGN.md)
@end

@interface PBAlbum : NSObject
@property (nonatomic, readonly, copy) NSString *albumId;    // "camera-roll", "library", "photo-stream", or
                                                            // "a-<persistent id, [A-Za-z0-9-] only>"
@property (nonatomic, readonly, copy) NSString *name;
@property (nonatomic, readonly, copy) NSString *kind;       // camera-roll | library | album | photo-stream
@property (nonatomic, readonly, copy) NSArray *itemIds;     // Photos app order (oldest first)
- (NSDictionary *)jsonObject;   // {"id","name","kind","count","cover","items"}
@end

// A reader for one original file. Not thread-safe; one per transfer; always call -close.
@protocol PBOriginalReader <NSObject>
@property (nonatomic, readonly) long long size;
// Reads up to len bytes at offset. Returns bytes read (> 0), 0 at end of file, -1 on error.
- (long)readAtOffset:(long long)offset into:(void *)buffer length:(size_t)len;
- (void)close;
@end

@interface PBLibrary : NSObject
+ (instancetype)shared;

- (void)start;    // main: asks for access if needed, builds the index, watches for changes

@property (nonatomic, readonly) PBAccess access;     // any thread
@property (nonatomic, readonly) NSUInteger version;  // any thread; 0 until the first index is ready

// Any thread (not main): waits up to `timeout` for the first index (returns NO if it isn't ready, or access is
// denied). Then the getters below answer from the current index.
- (BOOL)waitUntilReady:(NSTimeInterval)timeout;
- (NSArray *)albums;                                  // any thread; of PBAlbum in DESIGN.md order
- (PBItem *)itemWithId:(NSString *)itemId;            // any thread; nil if unknown
// Any thread: the whole /api/library JSON body, built once per version and cached.
- (NSData *)libraryJSON;

// Any thread (not main). JPEG data, cached; nil if the asset is gone.
- (NSData *)thumbnailJPEGForItem:(PBItem *)item;
- (NSData *)previewJPEGForItem:(PBItem *)item;

// Any thread (not main). Opens the original file for reading; nil and *error (short sentence) on failure.
- (id<PBOriginalReader>)openOriginalForItem:(PBItem *)item error:(NSString **)error;

// Any thread (not main). Saves a finished upload (a complete file at `path`, named `filename` by the computer) to
// the Camera Roll and waits for it (180 s + 1 s per 10 MB). The file is NOT deleted here. NO and *error (short sentence for
// people) on failure, e.g. "This video can't be played on iOS 6." / "PhotoBeam isn't allowed to add photos.".
- (BOOL)saveFileToCameraRoll:(NSString *)path filename:(NSString *)filename error:(NSString **)error;

// Any thread: hold items so a delete leaves them alone (a ZIP holds all of its items while it streams); NO and
// nothing held when one is being deleted right now. Every successful hold needs a release.
- (BOOL)holdItemIds:(NSArray *)ids;
- (void)releaseItemIds:(NSArray *)ids;
// Any thread: a delete is running (no new one can start); the private delete calls exist (known once the index
// has been built).
- (BOOL)isDeleting;
- (BOOL)deleteSupported;

// Deleting (DESIGN 5.1). Any thread: the ids among `ids` that are in the Camera Roll (order kept, no duplicates).
- (NSArray *)cameraRollIdsAmong:(NSArray *)ids;
// Main: YES when this iPhone can delete through the Photos library's own (private) call.
- (BOOL)canDelete;
// Main. Deletes Camera Roll items for good (iOS 6 has no Recently Deleted). Items not in the Camera Roll, gone, or
// being read for a transfer are left alone and counted as failed. `progress` and `completion` run on main;
// `deleted` = the ids that were deleted, `error` a short sentence for people or nil.
- (void)deleteItemIds:(NSArray *)ids
             progress:(void (^)(NSUInteger done, NSUInteger total))progress
           completion:(void (^)(NSArray *deleted, NSUInteger failed, NSString *error))completion;
@end
