// GENERATED CODE - DO NOT MODIFY BY HAND
// coverage:ignore-file
// ignore_for_file: type=lint, type=warning, deprecated_member_use, deprecated_member_use_from_same_package
// ignore_for_file: unused_element, deprecated_member_use, deprecated_member_use_from_same_package, use_function_type_syntax_for_parameters, unnecessary_const, avoid_init_to_null, invalid_override_different_default_values_named, prefer_expression_function_bodies, annotate_overrides, invalid_annotation_target, unnecessary_question_mark

part of 'events.dart';

// **************************************************************************
// FreezedGenerator
// **************************************************************************

// GENERATED CODE - DO NOT MODIFY BY HAND
// dart format off
T _$identity<T>(T value) => value;
/// @nodoc
mixin _$VaultUiEvent {





@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is VaultUiEvent);
}


@override
int get hashCode => runtimeType.hashCode;

@override
String toString() {
    return 'VaultUiEvent()';
}


}

/// @nodoc
class $VaultUiEventCopyWith<$Res>  {
$VaultUiEventCopyWith(VaultUiEvent _, $Res Function(VaultUiEvent) __);
}


/// Adds pattern-matching-related methods to [VaultUiEvent].
extension VaultUiEventPatterns on VaultUiEvent {
/// A variant of `map` that fallback to returning `orElse`.
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case final Subclass value:
///     return ...;
///   case _:
///     return orElse();
/// }
/// ```

@optionalTypeArgs TResult maybeMap<TResult extends Object?>({TResult Function( VaultUiEvent_Locked value)?  locked,TResult Function( VaultUiEvent_Unlocked value)?  unlocked,TResult Function( VaultUiEvent_SyncCompleted value)?  syncCompleted,TResult Function( VaultUiEvent_ItemUsed value)?  itemUsed,TResult Function( VaultUiEvent_DesktopEditRequested value)?  desktopEditRequested,TResult Function( VaultUiEvent_SshApprovalRequested value)?  sshApprovalRequested,TResult Function( VaultUiEvent_PasskeyUvRequested value)?  passkeyUvRequested,TResult Function( VaultUiEvent_PasskeyUvCancelled value)?  passkeyUvCancelled,TResult Function( VaultUiEvent_DesktopUnlockRequested value)?  desktopUnlockRequested,TResult Function( VaultUiEvent_Disconnected value)?  disconnected,required TResult orElse(),}){
final _that = this;
switch (_that) {
case VaultUiEvent_Locked() when locked != null:
return locked(_that);case VaultUiEvent_Unlocked() when unlocked != null:
return unlocked(_that);case VaultUiEvent_SyncCompleted() when syncCompleted != null:
return syncCompleted(_that);case VaultUiEvent_ItemUsed() when itemUsed != null:
return itemUsed(_that);case VaultUiEvent_DesktopEditRequested() when desktopEditRequested != null:
return desktopEditRequested(_that);case VaultUiEvent_SshApprovalRequested() when sshApprovalRequested != null:
return sshApprovalRequested(_that);case VaultUiEvent_PasskeyUvRequested() when passkeyUvRequested != null:
return passkeyUvRequested(_that);case VaultUiEvent_PasskeyUvCancelled() when passkeyUvCancelled != null:
return passkeyUvCancelled(_that);case VaultUiEvent_DesktopUnlockRequested() when desktopUnlockRequested != null:
return desktopUnlockRequested(_that);case VaultUiEvent_Disconnected() when disconnected != null:
return disconnected(_that);case _:
  return orElse();

}
}
/// A `switch`-like method, using callbacks.
///
/// Callbacks receives the raw object, upcasted.
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case final Subclass value:
///     return ...;
///   case final Subclass2 value:
///     return ...;
/// }
/// ```

@optionalTypeArgs TResult map<TResult extends Object?>({required TResult Function( VaultUiEvent_Locked value)  locked,required TResult Function( VaultUiEvent_Unlocked value)  unlocked,required TResult Function( VaultUiEvent_SyncCompleted value)  syncCompleted,required TResult Function( VaultUiEvent_ItemUsed value)  itemUsed,required TResult Function( VaultUiEvent_DesktopEditRequested value)  desktopEditRequested,required TResult Function( VaultUiEvent_SshApprovalRequested value)  sshApprovalRequested,required TResult Function( VaultUiEvent_PasskeyUvRequested value)  passkeyUvRequested,required TResult Function( VaultUiEvent_PasskeyUvCancelled value)  passkeyUvCancelled,required TResult Function( VaultUiEvent_DesktopUnlockRequested value)  desktopUnlockRequested,required TResult Function( VaultUiEvent_Disconnected value)  disconnected,}){
final _that = this;
switch (_that) {
case VaultUiEvent_Locked():
return locked(_that);case VaultUiEvent_Unlocked():
return unlocked(_that);case VaultUiEvent_SyncCompleted():
return syncCompleted(_that);case VaultUiEvent_ItemUsed():
return itemUsed(_that);case VaultUiEvent_DesktopEditRequested():
return desktopEditRequested(_that);case VaultUiEvent_SshApprovalRequested():
return sshApprovalRequested(_that);case VaultUiEvent_PasskeyUvRequested():
return passkeyUvRequested(_that);case VaultUiEvent_PasskeyUvCancelled():
return passkeyUvCancelled(_that);case VaultUiEvent_DesktopUnlockRequested():
return desktopUnlockRequested(_that);case VaultUiEvent_Disconnected():
return disconnected(_that);}
}
/// A variant of `map` that fallback to returning `null`.
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case final Subclass value:
///     return ...;
///   case _:
///     return null;
/// }
/// ```

@optionalTypeArgs TResult? mapOrNull<TResult extends Object?>({TResult? Function( VaultUiEvent_Locked value)?  locked,TResult? Function( VaultUiEvent_Unlocked value)?  unlocked,TResult? Function( VaultUiEvent_SyncCompleted value)?  syncCompleted,TResult? Function( VaultUiEvent_ItemUsed value)?  itemUsed,TResult? Function( VaultUiEvent_DesktopEditRequested value)?  desktopEditRequested,TResult? Function( VaultUiEvent_SshApprovalRequested value)?  sshApprovalRequested,TResult? Function( VaultUiEvent_PasskeyUvRequested value)?  passkeyUvRequested,TResult? Function( VaultUiEvent_PasskeyUvCancelled value)?  passkeyUvCancelled,TResult? Function( VaultUiEvent_DesktopUnlockRequested value)?  desktopUnlockRequested,TResult? Function( VaultUiEvent_Disconnected value)?  disconnected,}){
final _that = this;
switch (_that) {
case VaultUiEvent_Locked() when locked != null:
return locked(_that);case VaultUiEvent_Unlocked() when unlocked != null:
return unlocked(_that);case VaultUiEvent_SyncCompleted() when syncCompleted != null:
return syncCompleted(_that);case VaultUiEvent_ItemUsed() when itemUsed != null:
return itemUsed(_that);case VaultUiEvent_DesktopEditRequested() when desktopEditRequested != null:
return desktopEditRequested(_that);case VaultUiEvent_SshApprovalRequested() when sshApprovalRequested != null:
return sshApprovalRequested(_that);case VaultUiEvent_PasskeyUvRequested() when passkeyUvRequested != null:
return passkeyUvRequested(_that);case VaultUiEvent_PasskeyUvCancelled() when passkeyUvCancelled != null:
return passkeyUvCancelled(_that);case VaultUiEvent_DesktopUnlockRequested() when desktopUnlockRequested != null:
return desktopUnlockRequested(_that);case VaultUiEvent_Disconnected() when disconnected != null:
return disconnected(_that);case _:
  return null;

}
}
/// A variant of `when` that fallback to an `orElse` callback.
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case Subclass(:final field):
///     return ...;
///   case _:
///     return orElse();
/// }
/// ```

@optionalTypeArgs TResult maybeWhen<TResult extends Object?>({TResult Function()?  locked,TResult Function()?  unlocked,TResult Function()?  syncCompleted,TResult Function( String id,  PlatformInt64 lastUsedUtc)?  itemUsed,TResult Function( String draftJson)?  desktopEditRequested,TResult Function( String requestId,  String keyName,  String host)?  sshApprovalRequested,TResult Function( String requestId,  String rpId,  String origin,  String action,  String? userName,  String? persistMode,  String? targetItemName,  bool uvRequired)?  passkeyUvRequested,TResult Function( String requestId)?  passkeyUvCancelled,TResult Function( String reason)?  desktopUnlockRequested,TResult Function()?  disconnected,required TResult orElse(),}) {final _that = this;
switch (_that) {
case VaultUiEvent_Locked() when locked != null:
return locked();case VaultUiEvent_Unlocked() when unlocked != null:
return unlocked();case VaultUiEvent_SyncCompleted() when syncCompleted != null:
return syncCompleted();case VaultUiEvent_ItemUsed() when itemUsed != null:
return itemUsed(_that.id,_that.lastUsedUtc);case VaultUiEvent_DesktopEditRequested() when desktopEditRequested != null:
return desktopEditRequested(_that.draftJson);case VaultUiEvent_SshApprovalRequested() when sshApprovalRequested != null:
return sshApprovalRequested(_that.requestId,_that.keyName,_that.host);case VaultUiEvent_PasskeyUvRequested() when passkeyUvRequested != null:
return passkeyUvRequested(_that.requestId,_that.rpId,_that.origin,_that.action,_that.userName,_that.persistMode,_that.targetItemName,_that.uvRequired);case VaultUiEvent_PasskeyUvCancelled() when passkeyUvCancelled != null:
return passkeyUvCancelled(_that.requestId);case VaultUiEvent_DesktopUnlockRequested() when desktopUnlockRequested != null:
return desktopUnlockRequested(_that.reason);case VaultUiEvent_Disconnected() when disconnected != null:
return disconnected();case _:
  return orElse();

}
}
/// A `switch`-like method, using callbacks.
///
/// As opposed to `map`, this offers destructuring.
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case Subclass(:final field):
///     return ...;
///   case Subclass2(:final field2):
///     return ...;
/// }
/// ```

@optionalTypeArgs TResult when<TResult extends Object?>({required TResult Function()  locked,required TResult Function()  unlocked,required TResult Function()  syncCompleted,required TResult Function( String id,  PlatformInt64 lastUsedUtc)  itemUsed,required TResult Function( String draftJson)  desktopEditRequested,required TResult Function( String requestId,  String keyName,  String host)  sshApprovalRequested,required TResult Function( String requestId,  String rpId,  String origin,  String action,  String? userName,  String? persistMode,  String? targetItemName,  bool uvRequired)  passkeyUvRequested,required TResult Function( String requestId)  passkeyUvCancelled,required TResult Function( String reason)  desktopUnlockRequested,required TResult Function()  disconnected,}) {final _that = this;
switch (_that) {
case VaultUiEvent_Locked():
return locked();case VaultUiEvent_Unlocked():
return unlocked();case VaultUiEvent_SyncCompleted():
return syncCompleted();case VaultUiEvent_ItemUsed():
return itemUsed(_that.id,_that.lastUsedUtc);case VaultUiEvent_DesktopEditRequested():
return desktopEditRequested(_that.draftJson);case VaultUiEvent_SshApprovalRequested():
return sshApprovalRequested(_that.requestId,_that.keyName,_that.host);case VaultUiEvent_PasskeyUvRequested():
return passkeyUvRequested(_that.requestId,_that.rpId,_that.origin,_that.action,_that.userName,_that.persistMode,_that.targetItemName,_that.uvRequired);case VaultUiEvent_PasskeyUvCancelled():
return passkeyUvCancelled(_that.requestId);case VaultUiEvent_DesktopUnlockRequested():
return desktopUnlockRequested(_that.reason);case VaultUiEvent_Disconnected():
return disconnected();}
}
/// A variant of `when` that fallback to returning `null`
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case Subclass(:final field):
///     return ...;
///   case _:
///     return null;
/// }
/// ```

@optionalTypeArgs TResult? whenOrNull<TResult extends Object?>({TResult? Function()?  locked,TResult? Function()?  unlocked,TResult? Function()?  syncCompleted,TResult? Function( String id,  PlatformInt64 lastUsedUtc)?  itemUsed,TResult? Function( String draftJson)?  desktopEditRequested,TResult? Function( String requestId,  String keyName,  String host)?  sshApprovalRequested,TResult? Function( String requestId,  String rpId,  String origin,  String action,  String? userName,  String? persistMode,  String? targetItemName,  bool uvRequired)?  passkeyUvRequested,TResult? Function( String requestId)?  passkeyUvCancelled,TResult? Function( String reason)?  desktopUnlockRequested,TResult? Function()?  disconnected,}) {final _that = this;
switch (_that) {
case VaultUiEvent_Locked() when locked != null:
return locked();case VaultUiEvent_Unlocked() when unlocked != null:
return unlocked();case VaultUiEvent_SyncCompleted() when syncCompleted != null:
return syncCompleted();case VaultUiEvent_ItemUsed() when itemUsed != null:
return itemUsed(_that.id,_that.lastUsedUtc);case VaultUiEvent_DesktopEditRequested() when desktopEditRequested != null:
return desktopEditRequested(_that.draftJson);case VaultUiEvent_SshApprovalRequested() when sshApprovalRequested != null:
return sshApprovalRequested(_that.requestId,_that.keyName,_that.host);case VaultUiEvent_PasskeyUvRequested() when passkeyUvRequested != null:
return passkeyUvRequested(_that.requestId,_that.rpId,_that.origin,_that.action,_that.userName,_that.persistMode,_that.targetItemName,_that.uvRequired);case VaultUiEvent_PasskeyUvCancelled() when passkeyUvCancelled != null:
return passkeyUvCancelled(_that.requestId);case VaultUiEvent_DesktopUnlockRequested() when desktopUnlockRequested != null:
return desktopUnlockRequested(_that.reason);case VaultUiEvent_Disconnected() when disconnected != null:
return disconnected();case _:
  return null;

}
}

}

/// @nodoc


class VaultUiEvent_Locked extends VaultUiEvent {
  const VaultUiEvent_Locked(): super._();
  






@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is VaultUiEvent_Locked);
}


@override
int get hashCode => runtimeType.hashCode;

@override
String toString() {
    return 'VaultUiEvent.locked()';
}


}




/// @nodoc


class VaultUiEvent_Unlocked extends VaultUiEvent {
  const VaultUiEvent_Unlocked(): super._();
  






@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is VaultUiEvent_Unlocked);
}


@override
int get hashCode => runtimeType.hashCode;

@override
String toString() {
    return 'VaultUiEvent.unlocked()';
}


}




/// @nodoc


class VaultUiEvent_SyncCompleted extends VaultUiEvent {
  const VaultUiEvent_SyncCompleted(): super._();
  






@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is VaultUiEvent_SyncCompleted);
}


@override
int get hashCode => runtimeType.hashCode;

@override
String toString() {
    return 'VaultUiEvent.syncCompleted()';
}


}




/// @nodoc


class VaultUiEvent_ItemUsed extends VaultUiEvent {
  const VaultUiEvent_ItemUsed({required this.id, required this.lastUsedUtc}): super._();
  

 final  String id;
 final  PlatformInt64 lastUsedUtc;

/// Create a copy of VaultUiEvent
/// with the given fields replaced by the non-null parameter values.
@JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$VaultUiEvent_ItemUsedCopyWith<VaultUiEvent_ItemUsed> get copyWith => _$VaultUiEvent_ItemUsedCopyWithImpl<VaultUiEvent_ItemUsed>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is VaultUiEvent_ItemUsed&&(identical(other.id, id) || other.id == id)&&(identical(other.lastUsedUtc, lastUsedUtc) || other.lastUsedUtc == lastUsedUtc));
}


@override
int get hashCode {
    return Object.hash(runtimeType,id,lastUsedUtc);
}

@override
String toString() {
    return 'VaultUiEvent.itemUsed(id: $id, lastUsedUtc: $lastUsedUtc)';
}


}

/// @nodoc
abstract mixin class $VaultUiEvent_ItemUsedCopyWith<$Res> implements $VaultUiEventCopyWith<$Res> {
  factory $VaultUiEvent_ItemUsedCopyWith(VaultUiEvent_ItemUsed value, $Res Function(VaultUiEvent_ItemUsed) _then) = _$VaultUiEvent_ItemUsedCopyWithImpl;
@useResult
$Res call({
 String id, PlatformInt64 lastUsedUtc
});




}
/// @nodoc
class _$VaultUiEvent_ItemUsedCopyWithImpl<$Res>
    implements $VaultUiEvent_ItemUsedCopyWith<$Res> {
  _$VaultUiEvent_ItemUsedCopyWithImpl(this._self, this._then);

  final VaultUiEvent_ItemUsed _self;
  final $Res Function(VaultUiEvent_ItemUsed) _then;

/// Create a copy of VaultUiEvent
/// with the given fields replaced by the non-null parameter values.
@pragma('vm:prefer-inline') $Res call({Object? id = null,Object? lastUsedUtc = null,}) {
  return _then(VaultUiEvent_ItemUsed(
id: null == id ? _self.id : id // ignore: cast_nullable_to_non_nullable
as String,lastUsedUtc: null == lastUsedUtc ? _self.lastUsedUtc : lastUsedUtc // ignore: cast_nullable_to_non_nullable
as PlatformInt64,
  ));
}


}

/// @nodoc


class VaultUiEvent_DesktopEditRequested extends VaultUiEvent {
  const VaultUiEvent_DesktopEditRequested({required this.draftJson}): super._();
  

 final  String draftJson;

/// Create a copy of VaultUiEvent
/// with the given fields replaced by the non-null parameter values.
@JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$VaultUiEvent_DesktopEditRequestedCopyWith<VaultUiEvent_DesktopEditRequested> get copyWith => _$VaultUiEvent_DesktopEditRequestedCopyWithImpl<VaultUiEvent_DesktopEditRequested>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is VaultUiEvent_DesktopEditRequested&&(identical(other.draftJson, draftJson) || other.draftJson == draftJson));
}


@override
int get hashCode {
    return Object.hash(runtimeType,draftJson);
}

@override
String toString() {
    return 'VaultUiEvent.desktopEditRequested(draftJson: $draftJson)';
}


}

/// @nodoc
abstract mixin class $VaultUiEvent_DesktopEditRequestedCopyWith<$Res> implements $VaultUiEventCopyWith<$Res> {
  factory $VaultUiEvent_DesktopEditRequestedCopyWith(VaultUiEvent_DesktopEditRequested value, $Res Function(VaultUiEvent_DesktopEditRequested) _then) = _$VaultUiEvent_DesktopEditRequestedCopyWithImpl;
@useResult
$Res call({
 String draftJson
});




}
/// @nodoc
class _$VaultUiEvent_DesktopEditRequestedCopyWithImpl<$Res>
    implements $VaultUiEvent_DesktopEditRequestedCopyWith<$Res> {
  _$VaultUiEvent_DesktopEditRequestedCopyWithImpl(this._self, this._then);

  final VaultUiEvent_DesktopEditRequested _self;
  final $Res Function(VaultUiEvent_DesktopEditRequested) _then;

/// Create a copy of VaultUiEvent
/// with the given fields replaced by the non-null parameter values.
@pragma('vm:prefer-inline') $Res call({Object? draftJson = null,}) {
  return _then(VaultUiEvent_DesktopEditRequested(
draftJson: null == draftJson ? _self.draftJson : draftJson // ignore: cast_nullable_to_non_nullable
as String,
  ));
}


}

/// @nodoc


class VaultUiEvent_SshApprovalRequested extends VaultUiEvent {
  const VaultUiEvent_SshApprovalRequested({required this.requestId, required this.keyName, required this.host}): super._();
  

 final  String requestId;
 final  String keyName;
 final  String host;

/// Create a copy of VaultUiEvent
/// with the given fields replaced by the non-null parameter values.
@JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$VaultUiEvent_SshApprovalRequestedCopyWith<VaultUiEvent_SshApprovalRequested> get copyWith => _$VaultUiEvent_SshApprovalRequestedCopyWithImpl<VaultUiEvent_SshApprovalRequested>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is VaultUiEvent_SshApprovalRequested&&(identical(other.requestId, requestId) || other.requestId == requestId)&&(identical(other.keyName, keyName) || other.keyName == keyName)&&(identical(other.host, host) || other.host == host));
}


@override
int get hashCode {
    return Object.hash(runtimeType,requestId,keyName,host);
}

@override
String toString() {
    return 'VaultUiEvent.sshApprovalRequested(requestId: $requestId, keyName: $keyName, host: $host)';
}


}

/// @nodoc
abstract mixin class $VaultUiEvent_SshApprovalRequestedCopyWith<$Res> implements $VaultUiEventCopyWith<$Res> {
  factory $VaultUiEvent_SshApprovalRequestedCopyWith(VaultUiEvent_SshApprovalRequested value, $Res Function(VaultUiEvent_SshApprovalRequested) _then) = _$VaultUiEvent_SshApprovalRequestedCopyWithImpl;
@useResult
$Res call({
 String requestId, String keyName, String host
});




}
/// @nodoc
class _$VaultUiEvent_SshApprovalRequestedCopyWithImpl<$Res>
    implements $VaultUiEvent_SshApprovalRequestedCopyWith<$Res> {
  _$VaultUiEvent_SshApprovalRequestedCopyWithImpl(this._self, this._then);

  final VaultUiEvent_SshApprovalRequested _self;
  final $Res Function(VaultUiEvent_SshApprovalRequested) _then;

/// Create a copy of VaultUiEvent
/// with the given fields replaced by the non-null parameter values.
@pragma('vm:prefer-inline') $Res call({Object? requestId = null,Object? keyName = null,Object? host = null,}) {
  return _then(VaultUiEvent_SshApprovalRequested(
requestId: null == requestId ? _self.requestId : requestId // ignore: cast_nullable_to_non_nullable
as String,keyName: null == keyName ? _self.keyName : keyName // ignore: cast_nullable_to_non_nullable
as String,host: null == host ? _self.host : host // ignore: cast_nullable_to_non_nullable
as String,
  ));
}


}

/// @nodoc


class VaultUiEvent_PasskeyUvRequested extends VaultUiEvent {
  const VaultUiEvent_PasskeyUvRequested({required this.requestId, required this.rpId, required this.origin, required this.action, this.userName, this.persistMode, this.targetItemName, required this.uvRequired}): super._();
  

 final  String requestId;
 final  String rpId;
 final  String origin;
 final  String action;
 final  String? userName;
 final  String? persistMode;
 final  String? targetItemName;
 final  bool uvRequired;

/// Create a copy of VaultUiEvent
/// with the given fields replaced by the non-null parameter values.
@JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$VaultUiEvent_PasskeyUvRequestedCopyWith<VaultUiEvent_PasskeyUvRequested> get copyWith => _$VaultUiEvent_PasskeyUvRequestedCopyWithImpl<VaultUiEvent_PasskeyUvRequested>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is VaultUiEvent_PasskeyUvRequested&&(identical(other.requestId, requestId) || other.requestId == requestId)&&(identical(other.rpId, rpId) || other.rpId == rpId)&&(identical(other.origin, origin) || other.origin == origin)&&(identical(other.action, action) || other.action == action)&&(identical(other.userName, userName) || other.userName == userName)&&(identical(other.persistMode, persistMode) || other.persistMode == persistMode)&&(identical(other.targetItemName, targetItemName) || other.targetItemName == targetItemName)&&(identical(other.uvRequired, uvRequired) || other.uvRequired == uvRequired));
}


@override
int get hashCode {
    return Object.hash(runtimeType,requestId,rpId,origin,action,userName,persistMode,targetItemName,uvRequired);
}

@override
String toString() {
    return 'VaultUiEvent.passkeyUvRequested(requestId: $requestId, rpId: $rpId, origin: $origin, action: $action, userName: $userName, persistMode: $persistMode, targetItemName: $targetItemName, uvRequired: $uvRequired)';
}


}

/// @nodoc
abstract mixin class $VaultUiEvent_PasskeyUvRequestedCopyWith<$Res> implements $VaultUiEventCopyWith<$Res> {
  factory $VaultUiEvent_PasskeyUvRequestedCopyWith(VaultUiEvent_PasskeyUvRequested value, $Res Function(VaultUiEvent_PasskeyUvRequested) _then) = _$VaultUiEvent_PasskeyUvRequestedCopyWithImpl;
@useResult
$Res call({
 String requestId, String rpId, String origin, String action, String? userName, String? persistMode, String? targetItemName, bool uvRequired
});




}
/// @nodoc
class _$VaultUiEvent_PasskeyUvRequestedCopyWithImpl<$Res>
    implements $VaultUiEvent_PasskeyUvRequestedCopyWith<$Res> {
  _$VaultUiEvent_PasskeyUvRequestedCopyWithImpl(this._self, this._then);

  final VaultUiEvent_PasskeyUvRequested _self;
  final $Res Function(VaultUiEvent_PasskeyUvRequested) _then;

/// Create a copy of VaultUiEvent
/// with the given fields replaced by the non-null parameter values.
@pragma('vm:prefer-inline') $Res call({Object? requestId = null,Object? rpId = null,Object? origin = null,Object? action = null,Object? userName = freezed,Object? persistMode = freezed,Object? targetItemName = freezed,Object? uvRequired = null,}) {
  return _then(VaultUiEvent_PasskeyUvRequested(
requestId: null == requestId ? _self.requestId : requestId // ignore: cast_nullable_to_non_nullable
as String,rpId: null == rpId ? _self.rpId : rpId // ignore: cast_nullable_to_non_nullable
as String,origin: null == origin ? _self.origin : origin // ignore: cast_nullable_to_non_nullable
as String,action: null == action ? _self.action : action // ignore: cast_nullable_to_non_nullable
as String,userName: freezed == userName ? _self.userName : userName // ignore: cast_nullable_to_non_nullable
as String?,persistMode: freezed == persistMode ? _self.persistMode : persistMode // ignore: cast_nullable_to_non_nullable
as String?,targetItemName: freezed == targetItemName ? _self.targetItemName : targetItemName // ignore: cast_nullable_to_non_nullable
as String?,uvRequired: null == uvRequired ? _self.uvRequired : uvRequired // ignore: cast_nullable_to_non_nullable
as bool,
  ));
}


}

/// @nodoc


class VaultUiEvent_PasskeyUvCancelled extends VaultUiEvent {
  const VaultUiEvent_PasskeyUvCancelled({required this.requestId}): super._();
  

 final  String requestId;

/// Create a copy of VaultUiEvent
/// with the given fields replaced by the non-null parameter values.
@JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$VaultUiEvent_PasskeyUvCancelledCopyWith<VaultUiEvent_PasskeyUvCancelled> get copyWith => _$VaultUiEvent_PasskeyUvCancelledCopyWithImpl<VaultUiEvent_PasskeyUvCancelled>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is VaultUiEvent_PasskeyUvCancelled&&(identical(other.requestId, requestId) || other.requestId == requestId));
}


@override
int get hashCode {
    return Object.hash(runtimeType,requestId);
}

@override
String toString() {
    return 'VaultUiEvent.passkeyUvCancelled(requestId: $requestId)';
}


}

/// @nodoc
abstract mixin class $VaultUiEvent_PasskeyUvCancelledCopyWith<$Res> implements $VaultUiEventCopyWith<$Res> {
  factory $VaultUiEvent_PasskeyUvCancelledCopyWith(VaultUiEvent_PasskeyUvCancelled value, $Res Function(VaultUiEvent_PasskeyUvCancelled) _then) = _$VaultUiEvent_PasskeyUvCancelledCopyWithImpl;
@useResult
$Res call({
 String requestId
});




}
/// @nodoc
class _$VaultUiEvent_PasskeyUvCancelledCopyWithImpl<$Res>
    implements $VaultUiEvent_PasskeyUvCancelledCopyWith<$Res> {
  _$VaultUiEvent_PasskeyUvCancelledCopyWithImpl(this._self, this._then);

  final VaultUiEvent_PasskeyUvCancelled _self;
  final $Res Function(VaultUiEvent_PasskeyUvCancelled) _then;

/// Create a copy of VaultUiEvent
/// with the given fields replaced by the non-null parameter values.
@pragma('vm:prefer-inline') $Res call({Object? requestId = null,}) {
  return _then(VaultUiEvent_PasskeyUvCancelled(
requestId: null == requestId ? _self.requestId : requestId // ignore: cast_nullable_to_non_nullable
as String,
  ));
}


}

/// @nodoc


class VaultUiEvent_DesktopUnlockRequested extends VaultUiEvent {
  const VaultUiEvent_DesktopUnlockRequested({required this.reason}): super._();
  

 final  String reason;

/// Create a copy of VaultUiEvent
/// with the given fields replaced by the non-null parameter values.
@JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$VaultUiEvent_DesktopUnlockRequestedCopyWith<VaultUiEvent_DesktopUnlockRequested> get copyWith => _$VaultUiEvent_DesktopUnlockRequestedCopyWithImpl<VaultUiEvent_DesktopUnlockRequested>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is VaultUiEvent_DesktopUnlockRequested&&(identical(other.reason, reason) || other.reason == reason));
}


@override
int get hashCode {
    return Object.hash(runtimeType,reason);
}

@override
String toString() {
    return 'VaultUiEvent.desktopUnlockRequested(reason: $reason)';
}


}

/// @nodoc
abstract mixin class $VaultUiEvent_DesktopUnlockRequestedCopyWith<$Res> implements $VaultUiEventCopyWith<$Res> {
  factory $VaultUiEvent_DesktopUnlockRequestedCopyWith(VaultUiEvent_DesktopUnlockRequested value, $Res Function(VaultUiEvent_DesktopUnlockRequested) _then) = _$VaultUiEvent_DesktopUnlockRequestedCopyWithImpl;
@useResult
$Res call({
 String reason
});




}
/// @nodoc
class _$VaultUiEvent_DesktopUnlockRequestedCopyWithImpl<$Res>
    implements $VaultUiEvent_DesktopUnlockRequestedCopyWith<$Res> {
  _$VaultUiEvent_DesktopUnlockRequestedCopyWithImpl(this._self, this._then);

  final VaultUiEvent_DesktopUnlockRequested _self;
  final $Res Function(VaultUiEvent_DesktopUnlockRequested) _then;

/// Create a copy of VaultUiEvent
/// with the given fields replaced by the non-null parameter values.
@pragma('vm:prefer-inline') $Res call({Object? reason = null,}) {
  return _then(VaultUiEvent_DesktopUnlockRequested(
reason: null == reason ? _self.reason : reason // ignore: cast_nullable_to_non_nullable
as String,
  ));
}


}

/// @nodoc


class VaultUiEvent_Disconnected extends VaultUiEvent {
  const VaultUiEvent_Disconnected(): super._();
  






@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is VaultUiEvent_Disconnected);
}


@override
int get hashCode => runtimeType.hashCode;

@override
String toString() {
    return 'VaultUiEvent.disconnected()';
}


}




// dart format on
