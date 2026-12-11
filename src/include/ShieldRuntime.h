// ShieldRuntime.h —— shield 模块运行时（重建）
#pragma once
#import <Foundation/Foundation.h>
#include "ASValue.h"

namespace shield {
Module *lookup(NSString *imagePath, NSString *key);
}

// ObjC 侧小桥（AppRules.mm / ShieldRuntime.mm 共用）
shield::Module *bb_shield_module_lookup(NSString *imagePath, NSString *key);
id              bb_shield_module_member(shield::Module *m, NSString *name);
bool            bb_shield_validate(shield::Module *m);
