// GENERATED CODE - DO NOT MODIFY BY HAND
// coverage:ignore-file
// ignore_for_file: type=lint, type=warning, deprecated_member_use, deprecated_member_use_from_same_package
// ignore_for_file: unused_element, deprecated_member_use, deprecated_member_use_from_same_package, use_function_type_syntax_for_parameters, unnecessary_const, avoid_init_to_null, invalid_override_different_default_values_named, prefer_expression_function_bodies, annotate_overrides, invalid_annotation_target, unnecessary_question_mark

part of 'dto.dart';

// **************************************************************************
// FreezedGenerator
// **************************************************************************

// GENERATED CODE - DO NOT MODIFY BY HAND
// dart format off
T _$identity<T>(T value) => value;
/// @nodoc
mixin _$EncryptionProfileDto {





@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is EncryptionProfileDto);
}


@override
int get hashCode => runtimeType.hashCode;

@override
String toString() {
    return 'EncryptionProfileDto()';
}


}

/// @nodoc
class $EncryptionProfileDtoCopyWith<$Res>  {
$EncryptionProfileDtoCopyWith(EncryptionProfileDto _, $Res Function(EncryptionProfileDto) __);
}


/// Adds pattern-matching-related methods to [EncryptionProfileDto].
extension EncryptionProfileDtoPatterns on EncryptionProfileDto {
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

@optionalTypeArgs TResult maybeMap<TResult extends Object?>({TResult Function( EncryptionProfileDto_V1 value)?  v1,TResult Function( EncryptionProfileDto_V2 value)?  v2,TResult Function( EncryptionProfileDto_Unknown value)?  unknown,required TResult orElse(),}){
final _that = this;
switch (_that) {
case EncryptionProfileDto_V1() when v1 != null:
return v1(_that);case EncryptionProfileDto_V2() when v2 != null:
return v2(_that);case EncryptionProfileDto_Unknown() when unknown != null:
return unknown(_that);case _:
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

@optionalTypeArgs TResult map<TResult extends Object?>({required TResult Function( EncryptionProfileDto_V1 value)  v1,required TResult Function( EncryptionProfileDto_V2 value)  v2,required TResult Function( EncryptionProfileDto_Unknown value)  unknown,}){
final _that = this;
switch (_that) {
case EncryptionProfileDto_V1():
return v1(_that);case EncryptionProfileDto_V2():
return v2(_that);case EncryptionProfileDto_Unknown():
return unknown(_that);}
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

@optionalTypeArgs TResult? mapOrNull<TResult extends Object?>({TResult? Function( EncryptionProfileDto_V1 value)?  v1,TResult? Function( EncryptionProfileDto_V2 value)?  v2,TResult? Function( EncryptionProfileDto_Unknown value)?  unknown,}){
final _that = this;
switch (_that) {
case EncryptionProfileDto_V1() when v1 != null:
return v1(_that);case EncryptionProfileDto_V2() when v2 != null:
return v2(_that);case EncryptionProfileDto_Unknown() when unknown != null:
return unknown(_that);case _:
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

@optionalTypeArgs TResult maybeWhen<TResult extends Object?>({TResult Function()?  v1,TResult Function()?  v2,TResult Function( String tag)?  unknown,required TResult orElse(),}) {final _that = this;
switch (_that) {
case EncryptionProfileDto_V1() when v1 != null:
return v1();case EncryptionProfileDto_V2() when v2 != null:
return v2();case EncryptionProfileDto_Unknown() when unknown != null:
return unknown(_that.tag);case _:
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

@optionalTypeArgs TResult when<TResult extends Object?>({required TResult Function()  v1,required TResult Function()  v2,required TResult Function( String tag)  unknown,}) {final _that = this;
switch (_that) {
case EncryptionProfileDto_V1():
return v1();case EncryptionProfileDto_V2():
return v2();case EncryptionProfileDto_Unknown():
return unknown(_that.tag);}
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

@optionalTypeArgs TResult? whenOrNull<TResult extends Object?>({TResult? Function()?  v1,TResult? Function()?  v2,TResult? Function( String tag)?  unknown,}) {final _that = this;
switch (_that) {
case EncryptionProfileDto_V1() when v1 != null:
return v1();case EncryptionProfileDto_V2() when v2 != null:
return v2();case EncryptionProfileDto_Unknown() when unknown != null:
return unknown(_that.tag);case _:
  return null;

}
}

}

/// @nodoc


class EncryptionProfileDto_V1 extends EncryptionProfileDto {
  const EncryptionProfileDto_V1(): super._();
  






@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is EncryptionProfileDto_V1);
}


@override
int get hashCode => runtimeType.hashCode;

@override
String toString() {
    return 'EncryptionProfileDto.v1()';
}


}




/// @nodoc


class EncryptionProfileDto_V2 extends EncryptionProfileDto {
  const EncryptionProfileDto_V2(): super._();
  






@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is EncryptionProfileDto_V2);
}


@override
int get hashCode => runtimeType.hashCode;

@override
String toString() {
    return 'EncryptionProfileDto.v2()';
}


}




/// @nodoc


class EncryptionProfileDto_Unknown extends EncryptionProfileDto {
  const EncryptionProfileDto_Unknown({required this.tag}): super._();
  

 final  String tag;

/// Create a copy of EncryptionProfileDto
/// with the given fields replaced by the non-null parameter values.
@JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$EncryptionProfileDto_UnknownCopyWith<EncryptionProfileDto_Unknown> get copyWith => _$EncryptionProfileDto_UnknownCopyWithImpl<EncryptionProfileDto_Unknown>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is EncryptionProfileDto_Unknown&&(identical(other.tag, tag) || other.tag == tag));
}


@override
int get hashCode {
    return Object.hash(runtimeType,tag);
}

@override
String toString() {
    return 'EncryptionProfileDto.unknown(tag: $tag)';
}


}

/// @nodoc
abstract mixin class $EncryptionProfileDto_UnknownCopyWith<$Res> implements $EncryptionProfileDtoCopyWith<$Res> {
  factory $EncryptionProfileDto_UnknownCopyWith(EncryptionProfileDto_Unknown value, $Res Function(EncryptionProfileDto_Unknown) _then) = _$EncryptionProfileDto_UnknownCopyWithImpl;
@useResult
$Res call({
 String tag
});




}
/// @nodoc
class _$EncryptionProfileDto_UnknownCopyWithImpl<$Res>
    implements $EncryptionProfileDto_UnknownCopyWith<$Res> {
  _$EncryptionProfileDto_UnknownCopyWithImpl(this._self, this._then);

  final EncryptionProfileDto_Unknown _self;
  final $Res Function(EncryptionProfileDto_Unknown) _then;

/// Create a copy of EncryptionProfileDto
/// with the given fields replaced by the non-null parameter values.
@pragma('vm:prefer-inline') $Res call({Object? tag = null,}) {
  return _then(EncryptionProfileDto_Unknown(
tag: null == tag ? _self.tag : tag // ignore: cast_nullable_to_non_nullable
as String,
  ));
}


}

/// @nodoc
mixin _$FrbError {

 String get message;
/// Create a copy of FrbError
/// with the given fields replaced by the non-null parameter values.
@JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$FrbErrorCopyWith<FrbError> get copyWith => _$FrbErrorCopyWithImpl<FrbError>(this as FrbError, _$identity);



@override
bool operator ==(Object other) {
  final _this = this as FrbError;
  return identical(this, other) || (other.runtimeType == runtimeType&&other is FrbError&&(identical(other.message, _this.message) || other.message == _this.message));
}


@override
int get hashCode {
  final _this = this as FrbError;
  return Object.hash(runtimeType,_this.message);
}

@override
String toString() {
  final _this = this as FrbError;
  return 'FrbError(message: ${_this.message})';
}


}

/// @nodoc
abstract mixin class $FrbErrorCopyWith<$Res>  {
  factory $FrbErrorCopyWith(FrbError value, $Res Function(FrbError) _then) = _$FrbErrorCopyWithImpl;
@useResult
$Res call({
 String message
});




}
/// @nodoc
class _$FrbErrorCopyWithImpl<$Res>
    implements $FrbErrorCopyWith<$Res> {
  _$FrbErrorCopyWithImpl(this._self, this._then);

  final FrbError _self;
  final $Res Function(FrbError) _then;

/// Create a copy of FrbError
/// with the given fields replaced by the non-null parameter values.
@pragma('vm:prefer-inline') @override $Res call({Object? message = null,}) {
  return _then(_self.copyWith(
message: null == message ? _self.message : message // ignore: cast_nullable_to_non_nullable
as String,
  ));
}

}


/// Adds pattern-matching-related methods to [FrbError].
extension FrbErrorPatterns on FrbError {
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

@optionalTypeArgs TResult maybeMap<TResult extends Object?>({TResult Function( FrbError_Locked value)?  locked,TResult Function( FrbError_NetworkRequired value)?  networkRequired,TResult Function( FrbError_DowngradeConfirmationRequired value)?  downgradeConfirmationRequired,TResult Function( FrbError_ReadOnlyCollection value)?  readOnlyCollection,TResult Function( FrbError_SignatureInvalid value)?  signatureInvalid,TResult Function( FrbError_TwoFactorRequired value)?  twoFactorRequired,TResult Function( FrbError_NewDeviceVerificationRequired value)?  newDeviceVerificationRequired,TResult Function( FrbError_Unauthorized value)?  unauthorized,TResult Function( FrbError_VersionMismatch value)?  versionMismatch,TResult Function( FrbError_PlatformUnavailable value)?  platformUnavailable,TResult Function( FrbError_InvalidInput value)?  invalidInput,TResult Function( FrbError_NotFound value)?  notFound,TResult Function( FrbError_Conflict value)?  conflict,TResult Function( FrbError_Internal value)?  internal,required TResult orElse(),}){
final _that = this;
switch (_that) {
case FrbError_Locked() when locked != null:
return locked(_that);case FrbError_NetworkRequired() when networkRequired != null:
return networkRequired(_that);case FrbError_DowngradeConfirmationRequired() when downgradeConfirmationRequired != null:
return downgradeConfirmationRequired(_that);case FrbError_ReadOnlyCollection() when readOnlyCollection != null:
return readOnlyCollection(_that);case FrbError_SignatureInvalid() when signatureInvalid != null:
return signatureInvalid(_that);case FrbError_TwoFactorRequired() when twoFactorRequired != null:
return twoFactorRequired(_that);case FrbError_NewDeviceVerificationRequired() when newDeviceVerificationRequired != null:
return newDeviceVerificationRequired(_that);case FrbError_Unauthorized() when unauthorized != null:
return unauthorized(_that);case FrbError_VersionMismatch() when versionMismatch != null:
return versionMismatch(_that);case FrbError_PlatformUnavailable() when platformUnavailable != null:
return platformUnavailable(_that);case FrbError_InvalidInput() when invalidInput != null:
return invalidInput(_that);case FrbError_NotFound() when notFound != null:
return notFound(_that);case FrbError_Conflict() when conflict != null:
return conflict(_that);case FrbError_Internal() when internal != null:
return internal(_that);case _:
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

@optionalTypeArgs TResult map<TResult extends Object?>({required TResult Function( FrbError_Locked value)  locked,required TResult Function( FrbError_NetworkRequired value)  networkRequired,required TResult Function( FrbError_DowngradeConfirmationRequired value)  downgradeConfirmationRequired,required TResult Function( FrbError_ReadOnlyCollection value)  readOnlyCollection,required TResult Function( FrbError_SignatureInvalid value)  signatureInvalid,required TResult Function( FrbError_TwoFactorRequired value)  twoFactorRequired,required TResult Function( FrbError_NewDeviceVerificationRequired value)  newDeviceVerificationRequired,required TResult Function( FrbError_Unauthorized value)  unauthorized,required TResult Function( FrbError_VersionMismatch value)  versionMismatch,required TResult Function( FrbError_PlatformUnavailable value)  platformUnavailable,required TResult Function( FrbError_InvalidInput value)  invalidInput,required TResult Function( FrbError_NotFound value)  notFound,required TResult Function( FrbError_Conflict value)  conflict,required TResult Function( FrbError_Internal value)  internal,}){
final _that = this;
switch (_that) {
case FrbError_Locked():
return locked(_that);case FrbError_NetworkRequired():
return networkRequired(_that);case FrbError_DowngradeConfirmationRequired():
return downgradeConfirmationRequired(_that);case FrbError_ReadOnlyCollection():
return readOnlyCollection(_that);case FrbError_SignatureInvalid():
return signatureInvalid(_that);case FrbError_TwoFactorRequired():
return twoFactorRequired(_that);case FrbError_NewDeviceVerificationRequired():
return newDeviceVerificationRequired(_that);case FrbError_Unauthorized():
return unauthorized(_that);case FrbError_VersionMismatch():
return versionMismatch(_that);case FrbError_PlatformUnavailable():
return platformUnavailable(_that);case FrbError_InvalidInput():
return invalidInput(_that);case FrbError_NotFound():
return notFound(_that);case FrbError_Conflict():
return conflict(_that);case FrbError_Internal():
return internal(_that);}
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

@optionalTypeArgs TResult? mapOrNull<TResult extends Object?>({TResult? Function( FrbError_Locked value)?  locked,TResult? Function( FrbError_NetworkRequired value)?  networkRequired,TResult? Function( FrbError_DowngradeConfirmationRequired value)?  downgradeConfirmationRequired,TResult? Function( FrbError_ReadOnlyCollection value)?  readOnlyCollection,TResult? Function( FrbError_SignatureInvalid value)?  signatureInvalid,TResult? Function( FrbError_TwoFactorRequired value)?  twoFactorRequired,TResult? Function( FrbError_NewDeviceVerificationRequired value)?  newDeviceVerificationRequired,TResult? Function( FrbError_Unauthorized value)?  unauthorized,TResult? Function( FrbError_VersionMismatch value)?  versionMismatch,TResult? Function( FrbError_PlatformUnavailable value)?  platformUnavailable,TResult? Function( FrbError_InvalidInput value)?  invalidInput,TResult? Function( FrbError_NotFound value)?  notFound,TResult? Function( FrbError_Conflict value)?  conflict,TResult? Function( FrbError_Internal value)?  internal,}){
final _that = this;
switch (_that) {
case FrbError_Locked() when locked != null:
return locked(_that);case FrbError_NetworkRequired() when networkRequired != null:
return networkRequired(_that);case FrbError_DowngradeConfirmationRequired() when downgradeConfirmationRequired != null:
return downgradeConfirmationRequired(_that);case FrbError_ReadOnlyCollection() when readOnlyCollection != null:
return readOnlyCollection(_that);case FrbError_SignatureInvalid() when signatureInvalid != null:
return signatureInvalid(_that);case FrbError_TwoFactorRequired() when twoFactorRequired != null:
return twoFactorRequired(_that);case FrbError_NewDeviceVerificationRequired() when newDeviceVerificationRequired != null:
return newDeviceVerificationRequired(_that);case FrbError_Unauthorized() when unauthorized != null:
return unauthorized(_that);case FrbError_VersionMismatch() when versionMismatch != null:
return versionMismatch(_that);case FrbError_PlatformUnavailable() when platformUnavailable != null:
return platformUnavailable(_that);case FrbError_InvalidInput() when invalidInput != null:
return invalidInput(_that);case FrbError_NotFound() when notFound != null:
return notFound(_that);case FrbError_Conflict() when conflict != null:
return conflict(_that);case FrbError_Internal() when internal != null:
return internal(_that);case _:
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

@optionalTypeArgs TResult maybeWhen<TResult extends Object?>({TResult Function( String message)?  locked,TResult Function( String message)?  networkRequired,TResult Function( String message,  EncryptionProfileDto? downgradeFrom,  EncryptionProfileDto? downgradeTo)?  downgradeConfirmationRequired,TResult Function( String message)?  readOnlyCollection,TResult Function( String message)?  signatureInvalid,TResult Function( String message)?  twoFactorRequired,TResult Function( String message)?  newDeviceVerificationRequired,TResult Function( String message)?  unauthorized,TResult Function( String message)?  versionMismatch,TResult Function( String message)?  platformUnavailable,TResult Function( String message)?  invalidInput,TResult Function( String message)?  notFound,TResult Function( String message)?  conflict,TResult Function( String message)?  internal,required TResult orElse(),}) {final _that = this;
switch (_that) {
case FrbError_Locked() when locked != null:
return locked(_that.message);case FrbError_NetworkRequired() when networkRequired != null:
return networkRequired(_that.message);case FrbError_DowngradeConfirmationRequired() when downgradeConfirmationRequired != null:
return downgradeConfirmationRequired(_that.message,_that.downgradeFrom,_that.downgradeTo);case FrbError_ReadOnlyCollection() when readOnlyCollection != null:
return readOnlyCollection(_that.message);case FrbError_SignatureInvalid() when signatureInvalid != null:
return signatureInvalid(_that.message);case FrbError_TwoFactorRequired() when twoFactorRequired != null:
return twoFactorRequired(_that.message);case FrbError_NewDeviceVerificationRequired() when newDeviceVerificationRequired != null:
return newDeviceVerificationRequired(_that.message);case FrbError_Unauthorized() when unauthorized != null:
return unauthorized(_that.message);case FrbError_VersionMismatch() when versionMismatch != null:
return versionMismatch(_that.message);case FrbError_PlatformUnavailable() when platformUnavailable != null:
return platformUnavailable(_that.message);case FrbError_InvalidInput() when invalidInput != null:
return invalidInput(_that.message);case FrbError_NotFound() when notFound != null:
return notFound(_that.message);case FrbError_Conflict() when conflict != null:
return conflict(_that.message);case FrbError_Internal() when internal != null:
return internal(_that.message);case _:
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

@optionalTypeArgs TResult when<TResult extends Object?>({required TResult Function( String message)  locked,required TResult Function( String message)  networkRequired,required TResult Function( String message,  EncryptionProfileDto? downgradeFrom,  EncryptionProfileDto? downgradeTo)  downgradeConfirmationRequired,required TResult Function( String message)  readOnlyCollection,required TResult Function( String message)  signatureInvalid,required TResult Function( String message)  twoFactorRequired,required TResult Function( String message)  newDeviceVerificationRequired,required TResult Function( String message)  unauthorized,required TResult Function( String message)  versionMismatch,required TResult Function( String message)  platformUnavailable,required TResult Function( String message)  invalidInput,required TResult Function( String message)  notFound,required TResult Function( String message)  conflict,required TResult Function( String message)  internal,}) {final _that = this;
switch (_that) {
case FrbError_Locked():
return locked(_that.message);case FrbError_NetworkRequired():
return networkRequired(_that.message);case FrbError_DowngradeConfirmationRequired():
return downgradeConfirmationRequired(_that.message,_that.downgradeFrom,_that.downgradeTo);case FrbError_ReadOnlyCollection():
return readOnlyCollection(_that.message);case FrbError_SignatureInvalid():
return signatureInvalid(_that.message);case FrbError_TwoFactorRequired():
return twoFactorRequired(_that.message);case FrbError_NewDeviceVerificationRequired():
return newDeviceVerificationRequired(_that.message);case FrbError_Unauthorized():
return unauthorized(_that.message);case FrbError_VersionMismatch():
return versionMismatch(_that.message);case FrbError_PlatformUnavailable():
return platformUnavailable(_that.message);case FrbError_InvalidInput():
return invalidInput(_that.message);case FrbError_NotFound():
return notFound(_that.message);case FrbError_Conflict():
return conflict(_that.message);case FrbError_Internal():
return internal(_that.message);}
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

@optionalTypeArgs TResult? whenOrNull<TResult extends Object?>({TResult? Function( String message)?  locked,TResult? Function( String message)?  networkRequired,TResult? Function( String message,  EncryptionProfileDto? downgradeFrom,  EncryptionProfileDto? downgradeTo)?  downgradeConfirmationRequired,TResult? Function( String message)?  readOnlyCollection,TResult? Function( String message)?  signatureInvalid,TResult? Function( String message)?  twoFactorRequired,TResult? Function( String message)?  newDeviceVerificationRequired,TResult? Function( String message)?  unauthorized,TResult? Function( String message)?  versionMismatch,TResult? Function( String message)?  platformUnavailable,TResult? Function( String message)?  invalidInput,TResult? Function( String message)?  notFound,TResult? Function( String message)?  conflict,TResult? Function( String message)?  internal,}) {final _that = this;
switch (_that) {
case FrbError_Locked() when locked != null:
return locked(_that.message);case FrbError_NetworkRequired() when networkRequired != null:
return networkRequired(_that.message);case FrbError_DowngradeConfirmationRequired() when downgradeConfirmationRequired != null:
return downgradeConfirmationRequired(_that.message,_that.downgradeFrom,_that.downgradeTo);case FrbError_ReadOnlyCollection() when readOnlyCollection != null:
return readOnlyCollection(_that.message);case FrbError_SignatureInvalid() when signatureInvalid != null:
return signatureInvalid(_that.message);case FrbError_TwoFactorRequired() when twoFactorRequired != null:
return twoFactorRequired(_that.message);case FrbError_NewDeviceVerificationRequired() when newDeviceVerificationRequired != null:
return newDeviceVerificationRequired(_that.message);case FrbError_Unauthorized() when unauthorized != null:
return unauthorized(_that.message);case FrbError_VersionMismatch() when versionMismatch != null:
return versionMismatch(_that.message);case FrbError_PlatformUnavailable() when platformUnavailable != null:
return platformUnavailable(_that.message);case FrbError_InvalidInput() when invalidInput != null:
return invalidInput(_that.message);case FrbError_NotFound() when notFound != null:
return notFound(_that.message);case FrbError_Conflict() when conflict != null:
return conflict(_that.message);case FrbError_Internal() when internal != null:
return internal(_that.message);case _:
  return null;

}
}

}

/// @nodoc


class FrbError_Locked extends FrbError {
  const FrbError_Locked({required this.message}): super._();
  

@override final  String message;

/// Create a copy of FrbError
/// with the given fields replaced by the non-null parameter values.
@override @JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$FrbError_LockedCopyWith<FrbError_Locked> get copyWith => _$FrbError_LockedCopyWithImpl<FrbError_Locked>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is FrbError_Locked&&(identical(other.message, message) || other.message == message));
}


@override
int get hashCode {
    return Object.hash(runtimeType,message);
}

@override
String toString() {
    return 'FrbError.locked(message: $message)';
}


}

/// @nodoc
abstract mixin class $FrbError_LockedCopyWith<$Res> implements $FrbErrorCopyWith<$Res> {
  factory $FrbError_LockedCopyWith(FrbError_Locked value, $Res Function(FrbError_Locked) _then) = _$FrbError_LockedCopyWithImpl;
@override @useResult
$Res call({
 String message
});




}
/// @nodoc
class _$FrbError_LockedCopyWithImpl<$Res>
    implements $FrbError_LockedCopyWith<$Res> {
  _$FrbError_LockedCopyWithImpl(this._self, this._then);

  final FrbError_Locked _self;
  final $Res Function(FrbError_Locked) _then;

/// Create a copy of FrbError
/// with the given fields replaced by the non-null parameter values.
@override @pragma('vm:prefer-inline') $Res call({Object? message = null,}) {
  return _then(FrbError_Locked(
message: null == message ? _self.message : message // ignore: cast_nullable_to_non_nullable
as String,
  ));
}


}

/// @nodoc


class FrbError_NetworkRequired extends FrbError {
  const FrbError_NetworkRequired({required this.message}): super._();
  

@override final  String message;

/// Create a copy of FrbError
/// with the given fields replaced by the non-null parameter values.
@override @JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$FrbError_NetworkRequiredCopyWith<FrbError_NetworkRequired> get copyWith => _$FrbError_NetworkRequiredCopyWithImpl<FrbError_NetworkRequired>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is FrbError_NetworkRequired&&(identical(other.message, message) || other.message == message));
}


@override
int get hashCode {
    return Object.hash(runtimeType,message);
}

@override
String toString() {
    return 'FrbError.networkRequired(message: $message)';
}


}

/// @nodoc
abstract mixin class $FrbError_NetworkRequiredCopyWith<$Res> implements $FrbErrorCopyWith<$Res> {
  factory $FrbError_NetworkRequiredCopyWith(FrbError_NetworkRequired value, $Res Function(FrbError_NetworkRequired) _then) = _$FrbError_NetworkRequiredCopyWithImpl;
@override @useResult
$Res call({
 String message
});




}
/// @nodoc
class _$FrbError_NetworkRequiredCopyWithImpl<$Res>
    implements $FrbError_NetworkRequiredCopyWith<$Res> {
  _$FrbError_NetworkRequiredCopyWithImpl(this._self, this._then);

  final FrbError_NetworkRequired _self;
  final $Res Function(FrbError_NetworkRequired) _then;

/// Create a copy of FrbError
/// with the given fields replaced by the non-null parameter values.
@override @pragma('vm:prefer-inline') $Res call({Object? message = null,}) {
  return _then(FrbError_NetworkRequired(
message: null == message ? _self.message : message // ignore: cast_nullable_to_non_nullable
as String,
  ));
}


}

/// @nodoc


class FrbError_DowngradeConfirmationRequired extends FrbError {
  const FrbError_DowngradeConfirmationRequired({required this.message, this.downgradeFrom, this.downgradeTo}): super._();
  

@override final  String message;
 final  EncryptionProfileDto? downgradeFrom;
 final  EncryptionProfileDto? downgradeTo;

/// Create a copy of FrbError
/// with the given fields replaced by the non-null parameter values.
@override @JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$FrbError_DowngradeConfirmationRequiredCopyWith<FrbError_DowngradeConfirmationRequired> get copyWith => _$FrbError_DowngradeConfirmationRequiredCopyWithImpl<FrbError_DowngradeConfirmationRequired>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is FrbError_DowngradeConfirmationRequired&&(identical(other.message, message) || other.message == message)&&(identical(other.downgradeFrom, downgradeFrom) || other.downgradeFrom == downgradeFrom)&&(identical(other.downgradeTo, downgradeTo) || other.downgradeTo == downgradeTo));
}


@override
int get hashCode {
    return Object.hash(runtimeType,message,downgradeFrom,downgradeTo);
}

@override
String toString() {
    return 'FrbError.downgradeConfirmationRequired(message: $message, downgradeFrom: $downgradeFrom, downgradeTo: $downgradeTo)';
}


}

/// @nodoc
abstract mixin class $FrbError_DowngradeConfirmationRequiredCopyWith<$Res> implements $FrbErrorCopyWith<$Res> {
  factory $FrbError_DowngradeConfirmationRequiredCopyWith(FrbError_DowngradeConfirmationRequired value, $Res Function(FrbError_DowngradeConfirmationRequired) _then) = _$FrbError_DowngradeConfirmationRequiredCopyWithImpl;
@override @useResult
$Res call({
 String message, EncryptionProfileDto? downgradeFrom, EncryptionProfileDto? downgradeTo
});


$EncryptionProfileDtoCopyWith<$Res>? get downgradeFrom;$EncryptionProfileDtoCopyWith<$Res>? get downgradeTo;

}
/// @nodoc
class _$FrbError_DowngradeConfirmationRequiredCopyWithImpl<$Res>
    implements $FrbError_DowngradeConfirmationRequiredCopyWith<$Res> {
  _$FrbError_DowngradeConfirmationRequiredCopyWithImpl(this._self, this._then);

  final FrbError_DowngradeConfirmationRequired _self;
  final $Res Function(FrbError_DowngradeConfirmationRequired) _then;

/// Create a copy of FrbError
/// with the given fields replaced by the non-null parameter values.
@override @pragma('vm:prefer-inline') $Res call({Object? message = null,Object? downgradeFrom = freezed,Object? downgradeTo = freezed,}) {
  return _then(FrbError_DowngradeConfirmationRequired(
message: null == message ? _self.message : message // ignore: cast_nullable_to_non_nullable
as String,downgradeFrom: freezed == downgradeFrom ? _self.downgradeFrom : downgradeFrom // ignore: cast_nullable_to_non_nullable
as EncryptionProfileDto?,downgradeTo: freezed == downgradeTo ? _self.downgradeTo : downgradeTo // ignore: cast_nullable_to_non_nullable
as EncryptionProfileDto?,
  ));
}

/// Create a copy of FrbError
/// with the given fields replaced by the non-null parameter values.
@override
@pragma('vm:prefer-inline')
$EncryptionProfileDtoCopyWith<$Res>? get downgradeFrom {
    if (_self.downgradeFrom == null) {
    return null;
  }

  return $EncryptionProfileDtoCopyWith<$Res>(_self.downgradeFrom!, (value) {
    return _then(_self.copyWith(downgradeFrom: value));
  });
}/// Create a copy of FrbError
/// with the given fields replaced by the non-null parameter values.
@override
@pragma('vm:prefer-inline')
$EncryptionProfileDtoCopyWith<$Res>? get downgradeTo {
    if (_self.downgradeTo == null) {
    return null;
  }

  return $EncryptionProfileDtoCopyWith<$Res>(_self.downgradeTo!, (value) {
    return _then(_self.copyWith(downgradeTo: value));
  });
}
}

/// @nodoc


class FrbError_ReadOnlyCollection extends FrbError {
  const FrbError_ReadOnlyCollection({required this.message}): super._();
  

@override final  String message;

/// Create a copy of FrbError
/// with the given fields replaced by the non-null parameter values.
@override @JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$FrbError_ReadOnlyCollectionCopyWith<FrbError_ReadOnlyCollection> get copyWith => _$FrbError_ReadOnlyCollectionCopyWithImpl<FrbError_ReadOnlyCollection>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is FrbError_ReadOnlyCollection&&(identical(other.message, message) || other.message == message));
}


@override
int get hashCode {
    return Object.hash(runtimeType,message);
}

@override
String toString() {
    return 'FrbError.readOnlyCollection(message: $message)';
}


}

/// @nodoc
abstract mixin class $FrbError_ReadOnlyCollectionCopyWith<$Res> implements $FrbErrorCopyWith<$Res> {
  factory $FrbError_ReadOnlyCollectionCopyWith(FrbError_ReadOnlyCollection value, $Res Function(FrbError_ReadOnlyCollection) _then) = _$FrbError_ReadOnlyCollectionCopyWithImpl;
@override @useResult
$Res call({
 String message
});




}
/// @nodoc
class _$FrbError_ReadOnlyCollectionCopyWithImpl<$Res>
    implements $FrbError_ReadOnlyCollectionCopyWith<$Res> {
  _$FrbError_ReadOnlyCollectionCopyWithImpl(this._self, this._then);

  final FrbError_ReadOnlyCollection _self;
  final $Res Function(FrbError_ReadOnlyCollection) _then;

/// Create a copy of FrbError
/// with the given fields replaced by the non-null parameter values.
@override @pragma('vm:prefer-inline') $Res call({Object? message = null,}) {
  return _then(FrbError_ReadOnlyCollection(
message: null == message ? _self.message : message // ignore: cast_nullable_to_non_nullable
as String,
  ));
}


}

/// @nodoc


class FrbError_SignatureInvalid extends FrbError {
  const FrbError_SignatureInvalid({required this.message}): super._();
  

@override final  String message;

/// Create a copy of FrbError
/// with the given fields replaced by the non-null parameter values.
@override @JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$FrbError_SignatureInvalidCopyWith<FrbError_SignatureInvalid> get copyWith => _$FrbError_SignatureInvalidCopyWithImpl<FrbError_SignatureInvalid>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is FrbError_SignatureInvalid&&(identical(other.message, message) || other.message == message));
}


@override
int get hashCode {
    return Object.hash(runtimeType,message);
}

@override
String toString() {
    return 'FrbError.signatureInvalid(message: $message)';
}


}

/// @nodoc
abstract mixin class $FrbError_SignatureInvalidCopyWith<$Res> implements $FrbErrorCopyWith<$Res> {
  factory $FrbError_SignatureInvalidCopyWith(FrbError_SignatureInvalid value, $Res Function(FrbError_SignatureInvalid) _then) = _$FrbError_SignatureInvalidCopyWithImpl;
@override @useResult
$Res call({
 String message
});




}
/// @nodoc
class _$FrbError_SignatureInvalidCopyWithImpl<$Res>
    implements $FrbError_SignatureInvalidCopyWith<$Res> {
  _$FrbError_SignatureInvalidCopyWithImpl(this._self, this._then);

  final FrbError_SignatureInvalid _self;
  final $Res Function(FrbError_SignatureInvalid) _then;

/// Create a copy of FrbError
/// with the given fields replaced by the non-null parameter values.
@override @pragma('vm:prefer-inline') $Res call({Object? message = null,}) {
  return _then(FrbError_SignatureInvalid(
message: null == message ? _self.message : message // ignore: cast_nullable_to_non_nullable
as String,
  ));
}


}

/// @nodoc


class FrbError_TwoFactorRequired extends FrbError {
  const FrbError_TwoFactorRequired({required this.message}): super._();
  

@override final  String message;

/// Create a copy of FrbError
/// with the given fields replaced by the non-null parameter values.
@override @JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$FrbError_TwoFactorRequiredCopyWith<FrbError_TwoFactorRequired> get copyWith => _$FrbError_TwoFactorRequiredCopyWithImpl<FrbError_TwoFactorRequired>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is FrbError_TwoFactorRequired&&(identical(other.message, message) || other.message == message));
}


@override
int get hashCode {
    return Object.hash(runtimeType,message);
}

@override
String toString() {
    return 'FrbError.twoFactorRequired(message: $message)';
}


}

/// @nodoc
abstract mixin class $FrbError_TwoFactorRequiredCopyWith<$Res> implements $FrbErrorCopyWith<$Res> {
  factory $FrbError_TwoFactorRequiredCopyWith(FrbError_TwoFactorRequired value, $Res Function(FrbError_TwoFactorRequired) _then) = _$FrbError_TwoFactorRequiredCopyWithImpl;
@override @useResult
$Res call({
 String message
});




}
/// @nodoc
class _$FrbError_TwoFactorRequiredCopyWithImpl<$Res>
    implements $FrbError_TwoFactorRequiredCopyWith<$Res> {
  _$FrbError_TwoFactorRequiredCopyWithImpl(this._self, this._then);

  final FrbError_TwoFactorRequired _self;
  final $Res Function(FrbError_TwoFactorRequired) _then;

/// Create a copy of FrbError
/// with the given fields replaced by the non-null parameter values.
@override @pragma('vm:prefer-inline') $Res call({Object? message = null,}) {
  return _then(FrbError_TwoFactorRequired(
message: null == message ? _self.message : message // ignore: cast_nullable_to_non_nullable
as String,
  ));
}


}

/// @nodoc


class FrbError_NewDeviceVerificationRequired extends FrbError {
  const FrbError_NewDeviceVerificationRequired({required this.message}): super._();
  

@override final  String message;

/// Create a copy of FrbError
/// with the given fields replaced by the non-null parameter values.
@override @JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$FrbError_NewDeviceVerificationRequiredCopyWith<FrbError_NewDeviceVerificationRequired> get copyWith => _$FrbError_NewDeviceVerificationRequiredCopyWithImpl<FrbError_NewDeviceVerificationRequired>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is FrbError_NewDeviceVerificationRequired&&(identical(other.message, message) || other.message == message));
}


@override
int get hashCode {
    return Object.hash(runtimeType,message);
}

@override
String toString() {
    return 'FrbError.newDeviceVerificationRequired(message: $message)';
}


}

/// @nodoc
abstract mixin class $FrbError_NewDeviceVerificationRequiredCopyWith<$Res> implements $FrbErrorCopyWith<$Res> {
  factory $FrbError_NewDeviceVerificationRequiredCopyWith(FrbError_NewDeviceVerificationRequired value, $Res Function(FrbError_NewDeviceVerificationRequired) _then) = _$FrbError_NewDeviceVerificationRequiredCopyWithImpl;
@override @useResult
$Res call({
 String message
});




}
/// @nodoc
class _$FrbError_NewDeviceVerificationRequiredCopyWithImpl<$Res>
    implements $FrbError_NewDeviceVerificationRequiredCopyWith<$Res> {
  _$FrbError_NewDeviceVerificationRequiredCopyWithImpl(this._self, this._then);

  final FrbError_NewDeviceVerificationRequired _self;
  final $Res Function(FrbError_NewDeviceVerificationRequired) _then;

/// Create a copy of FrbError
/// with the given fields replaced by the non-null parameter values.
@override @pragma('vm:prefer-inline') $Res call({Object? message = null,}) {
  return _then(FrbError_NewDeviceVerificationRequired(
message: null == message ? _self.message : message // ignore: cast_nullable_to_non_nullable
as String,
  ));
}


}

/// @nodoc


class FrbError_Unauthorized extends FrbError {
  const FrbError_Unauthorized({required this.message}): super._();
  

@override final  String message;

/// Create a copy of FrbError
/// with the given fields replaced by the non-null parameter values.
@override @JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$FrbError_UnauthorizedCopyWith<FrbError_Unauthorized> get copyWith => _$FrbError_UnauthorizedCopyWithImpl<FrbError_Unauthorized>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is FrbError_Unauthorized&&(identical(other.message, message) || other.message == message));
}


@override
int get hashCode {
    return Object.hash(runtimeType,message);
}

@override
String toString() {
    return 'FrbError.unauthorized(message: $message)';
}


}

/// @nodoc
abstract mixin class $FrbError_UnauthorizedCopyWith<$Res> implements $FrbErrorCopyWith<$Res> {
  factory $FrbError_UnauthorizedCopyWith(FrbError_Unauthorized value, $Res Function(FrbError_Unauthorized) _then) = _$FrbError_UnauthorizedCopyWithImpl;
@override @useResult
$Res call({
 String message
});




}
/// @nodoc
class _$FrbError_UnauthorizedCopyWithImpl<$Res>
    implements $FrbError_UnauthorizedCopyWith<$Res> {
  _$FrbError_UnauthorizedCopyWithImpl(this._self, this._then);

  final FrbError_Unauthorized _self;
  final $Res Function(FrbError_Unauthorized) _then;

/// Create a copy of FrbError
/// with the given fields replaced by the non-null parameter values.
@override @pragma('vm:prefer-inline') $Res call({Object? message = null,}) {
  return _then(FrbError_Unauthorized(
message: null == message ? _self.message : message // ignore: cast_nullable_to_non_nullable
as String,
  ));
}


}

/// @nodoc


class FrbError_VersionMismatch extends FrbError {
  const FrbError_VersionMismatch({required this.message}): super._();
  

@override final  String message;

/// Create a copy of FrbError
/// with the given fields replaced by the non-null parameter values.
@override @JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$FrbError_VersionMismatchCopyWith<FrbError_VersionMismatch> get copyWith => _$FrbError_VersionMismatchCopyWithImpl<FrbError_VersionMismatch>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is FrbError_VersionMismatch&&(identical(other.message, message) || other.message == message));
}


@override
int get hashCode {
    return Object.hash(runtimeType,message);
}

@override
String toString() {
    return 'FrbError.versionMismatch(message: $message)';
}


}

/// @nodoc
abstract mixin class $FrbError_VersionMismatchCopyWith<$Res> implements $FrbErrorCopyWith<$Res> {
  factory $FrbError_VersionMismatchCopyWith(FrbError_VersionMismatch value, $Res Function(FrbError_VersionMismatch) _then) = _$FrbError_VersionMismatchCopyWithImpl;
@override @useResult
$Res call({
 String message
});




}
/// @nodoc
class _$FrbError_VersionMismatchCopyWithImpl<$Res>
    implements $FrbError_VersionMismatchCopyWith<$Res> {
  _$FrbError_VersionMismatchCopyWithImpl(this._self, this._then);

  final FrbError_VersionMismatch _self;
  final $Res Function(FrbError_VersionMismatch) _then;

/// Create a copy of FrbError
/// with the given fields replaced by the non-null parameter values.
@override @pragma('vm:prefer-inline') $Res call({Object? message = null,}) {
  return _then(FrbError_VersionMismatch(
message: null == message ? _self.message : message // ignore: cast_nullable_to_non_nullable
as String,
  ));
}


}

/// @nodoc


class FrbError_PlatformUnavailable extends FrbError {
  const FrbError_PlatformUnavailable({required this.message}): super._();
  

@override final  String message;

/// Create a copy of FrbError
/// with the given fields replaced by the non-null parameter values.
@override @JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$FrbError_PlatformUnavailableCopyWith<FrbError_PlatformUnavailable> get copyWith => _$FrbError_PlatformUnavailableCopyWithImpl<FrbError_PlatformUnavailable>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is FrbError_PlatformUnavailable&&(identical(other.message, message) || other.message == message));
}


@override
int get hashCode {
    return Object.hash(runtimeType,message);
}

@override
String toString() {
    return 'FrbError.platformUnavailable(message: $message)';
}


}

/// @nodoc
abstract mixin class $FrbError_PlatformUnavailableCopyWith<$Res> implements $FrbErrorCopyWith<$Res> {
  factory $FrbError_PlatformUnavailableCopyWith(FrbError_PlatformUnavailable value, $Res Function(FrbError_PlatformUnavailable) _then) = _$FrbError_PlatformUnavailableCopyWithImpl;
@override @useResult
$Res call({
 String message
});




}
/// @nodoc
class _$FrbError_PlatformUnavailableCopyWithImpl<$Res>
    implements $FrbError_PlatformUnavailableCopyWith<$Res> {
  _$FrbError_PlatformUnavailableCopyWithImpl(this._self, this._then);

  final FrbError_PlatformUnavailable _self;
  final $Res Function(FrbError_PlatformUnavailable) _then;

/// Create a copy of FrbError
/// with the given fields replaced by the non-null parameter values.
@override @pragma('vm:prefer-inline') $Res call({Object? message = null,}) {
  return _then(FrbError_PlatformUnavailable(
message: null == message ? _self.message : message // ignore: cast_nullable_to_non_nullable
as String,
  ));
}


}

/// @nodoc


class FrbError_InvalidInput extends FrbError {
  const FrbError_InvalidInput({required this.message}): super._();
  

@override final  String message;

/// Create a copy of FrbError
/// with the given fields replaced by the non-null parameter values.
@override @JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$FrbError_InvalidInputCopyWith<FrbError_InvalidInput> get copyWith => _$FrbError_InvalidInputCopyWithImpl<FrbError_InvalidInput>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is FrbError_InvalidInput&&(identical(other.message, message) || other.message == message));
}


@override
int get hashCode {
    return Object.hash(runtimeType,message);
}

@override
String toString() {
    return 'FrbError.invalidInput(message: $message)';
}


}

/// @nodoc
abstract mixin class $FrbError_InvalidInputCopyWith<$Res> implements $FrbErrorCopyWith<$Res> {
  factory $FrbError_InvalidInputCopyWith(FrbError_InvalidInput value, $Res Function(FrbError_InvalidInput) _then) = _$FrbError_InvalidInputCopyWithImpl;
@override @useResult
$Res call({
 String message
});




}
/// @nodoc
class _$FrbError_InvalidInputCopyWithImpl<$Res>
    implements $FrbError_InvalidInputCopyWith<$Res> {
  _$FrbError_InvalidInputCopyWithImpl(this._self, this._then);

  final FrbError_InvalidInput _self;
  final $Res Function(FrbError_InvalidInput) _then;

/// Create a copy of FrbError
/// with the given fields replaced by the non-null parameter values.
@override @pragma('vm:prefer-inline') $Res call({Object? message = null,}) {
  return _then(FrbError_InvalidInput(
message: null == message ? _self.message : message // ignore: cast_nullable_to_non_nullable
as String,
  ));
}


}

/// @nodoc


class FrbError_NotFound extends FrbError {
  const FrbError_NotFound({required this.message}): super._();
  

@override final  String message;

/// Create a copy of FrbError
/// with the given fields replaced by the non-null parameter values.
@override @JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$FrbError_NotFoundCopyWith<FrbError_NotFound> get copyWith => _$FrbError_NotFoundCopyWithImpl<FrbError_NotFound>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is FrbError_NotFound&&(identical(other.message, message) || other.message == message));
}


@override
int get hashCode {
    return Object.hash(runtimeType,message);
}

@override
String toString() {
    return 'FrbError.notFound(message: $message)';
}


}

/// @nodoc
abstract mixin class $FrbError_NotFoundCopyWith<$Res> implements $FrbErrorCopyWith<$Res> {
  factory $FrbError_NotFoundCopyWith(FrbError_NotFound value, $Res Function(FrbError_NotFound) _then) = _$FrbError_NotFoundCopyWithImpl;
@override @useResult
$Res call({
 String message
});




}
/// @nodoc
class _$FrbError_NotFoundCopyWithImpl<$Res>
    implements $FrbError_NotFoundCopyWith<$Res> {
  _$FrbError_NotFoundCopyWithImpl(this._self, this._then);

  final FrbError_NotFound _self;
  final $Res Function(FrbError_NotFound) _then;

/// Create a copy of FrbError
/// with the given fields replaced by the non-null parameter values.
@override @pragma('vm:prefer-inline') $Res call({Object? message = null,}) {
  return _then(FrbError_NotFound(
message: null == message ? _self.message : message // ignore: cast_nullable_to_non_nullable
as String,
  ));
}


}

/// @nodoc


class FrbError_Conflict extends FrbError {
  const FrbError_Conflict({required this.message}): super._();
  

@override final  String message;

/// Create a copy of FrbError
/// with the given fields replaced by the non-null parameter values.
@override @JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$FrbError_ConflictCopyWith<FrbError_Conflict> get copyWith => _$FrbError_ConflictCopyWithImpl<FrbError_Conflict>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is FrbError_Conflict&&(identical(other.message, message) || other.message == message));
}


@override
int get hashCode {
    return Object.hash(runtimeType,message);
}

@override
String toString() {
    return 'FrbError.conflict(message: $message)';
}


}

/// @nodoc
abstract mixin class $FrbError_ConflictCopyWith<$Res> implements $FrbErrorCopyWith<$Res> {
  factory $FrbError_ConflictCopyWith(FrbError_Conflict value, $Res Function(FrbError_Conflict) _then) = _$FrbError_ConflictCopyWithImpl;
@override @useResult
$Res call({
 String message
});




}
/// @nodoc
class _$FrbError_ConflictCopyWithImpl<$Res>
    implements $FrbError_ConflictCopyWith<$Res> {
  _$FrbError_ConflictCopyWithImpl(this._self, this._then);

  final FrbError_Conflict _self;
  final $Res Function(FrbError_Conflict) _then;

/// Create a copy of FrbError
/// with the given fields replaced by the non-null parameter values.
@override @pragma('vm:prefer-inline') $Res call({Object? message = null,}) {
  return _then(FrbError_Conflict(
message: null == message ? _self.message : message // ignore: cast_nullable_to_non_nullable
as String,
  ));
}


}

/// @nodoc


class FrbError_Internal extends FrbError {
  const FrbError_Internal({required this.message}): super._();
  

@override final  String message;

/// Create a copy of FrbError
/// with the given fields replaced by the non-null parameter values.
@override @JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$FrbError_InternalCopyWith<FrbError_Internal> get copyWith => _$FrbError_InternalCopyWithImpl<FrbError_Internal>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is FrbError_Internal&&(identical(other.message, message) || other.message == message));
}


@override
int get hashCode {
    return Object.hash(runtimeType,message);
}

@override
String toString() {
    return 'FrbError.internal(message: $message)';
}


}

/// @nodoc
abstract mixin class $FrbError_InternalCopyWith<$Res> implements $FrbErrorCopyWith<$Res> {
  factory $FrbError_InternalCopyWith(FrbError_Internal value, $Res Function(FrbError_Internal) _then) = _$FrbError_InternalCopyWithImpl;
@override @useResult
$Res call({
 String message
});




}
/// @nodoc
class _$FrbError_InternalCopyWithImpl<$Res>
    implements $FrbError_InternalCopyWith<$Res> {
  _$FrbError_InternalCopyWithImpl(this._self, this._then);

  final FrbError_Internal _self;
  final $Res Function(FrbError_Internal) _then;

/// Create a copy of FrbError
/// with the given fields replaced by the non-null parameter values.
@override @pragma('vm:prefer-inline') $Res call({Object? message = null,}) {
  return _then(FrbError_Internal(
message: null == message ? _self.message : message // ignore: cast_nullable_to_non_nullable
as String,
  ));
}


}

/// @nodoc
mixin _$SignatureStatusDto {





@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is SignatureStatusDto);
}


@override
int get hashCode => runtimeType.hashCode;

@override
String toString() {
    return 'SignatureStatusDto()';
}


}

/// @nodoc
class $SignatureStatusDtoCopyWith<$Res>  {
$SignatureStatusDtoCopyWith(SignatureStatusDto _, $Res Function(SignatureStatusDto) __);
}


/// Adds pattern-matching-related methods to [SignatureStatusDto].
extension SignatureStatusDtoPatterns on SignatureStatusDto {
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

@optionalTypeArgs TResult maybeMap<TResult extends Object?>({TResult Function( SignatureStatusDto_Verified value)?  verified,TResult Function( SignatureStatusDto_Missing value)?  missing,TResult Function( SignatureStatusDto_Invalid value)?  invalid,required TResult orElse(),}){
final _that = this;
switch (_that) {
case SignatureStatusDto_Verified() when verified != null:
return verified(_that);case SignatureStatusDto_Missing() when missing != null:
return missing(_that);case SignatureStatusDto_Invalid() when invalid != null:
return invalid(_that);case _:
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

@optionalTypeArgs TResult map<TResult extends Object?>({required TResult Function( SignatureStatusDto_Verified value)  verified,required TResult Function( SignatureStatusDto_Missing value)  missing,required TResult Function( SignatureStatusDto_Invalid value)  invalid,}){
final _that = this;
switch (_that) {
case SignatureStatusDto_Verified():
return verified(_that);case SignatureStatusDto_Missing():
return missing(_that);case SignatureStatusDto_Invalid():
return invalid(_that);}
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

@optionalTypeArgs TResult? mapOrNull<TResult extends Object?>({TResult? Function( SignatureStatusDto_Verified value)?  verified,TResult? Function( SignatureStatusDto_Missing value)?  missing,TResult? Function( SignatureStatusDto_Invalid value)?  invalid,}){
final _that = this;
switch (_that) {
case SignatureStatusDto_Verified() when verified != null:
return verified(_that);case SignatureStatusDto_Missing() when missing != null:
return missing(_that);case SignatureStatusDto_Invalid() when invalid != null:
return invalid(_that);case _:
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

@optionalTypeArgs TResult maybeWhen<TResult extends Object?>({TResult Function()?  verified,TResult Function()?  missing,TResult Function( String reason)?  invalid,required TResult orElse(),}) {final _that = this;
switch (_that) {
case SignatureStatusDto_Verified() when verified != null:
return verified();case SignatureStatusDto_Missing() when missing != null:
return missing();case SignatureStatusDto_Invalid() when invalid != null:
return invalid(_that.reason);case _:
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

@optionalTypeArgs TResult when<TResult extends Object?>({required TResult Function()  verified,required TResult Function()  missing,required TResult Function( String reason)  invalid,}) {final _that = this;
switch (_that) {
case SignatureStatusDto_Verified():
return verified();case SignatureStatusDto_Missing():
return missing();case SignatureStatusDto_Invalid():
return invalid(_that.reason);}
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

@optionalTypeArgs TResult? whenOrNull<TResult extends Object?>({TResult? Function()?  verified,TResult? Function()?  missing,TResult? Function( String reason)?  invalid,}) {final _that = this;
switch (_that) {
case SignatureStatusDto_Verified() when verified != null:
return verified();case SignatureStatusDto_Missing() when missing != null:
return missing();case SignatureStatusDto_Invalid() when invalid != null:
return invalid(_that.reason);case _:
  return null;

}
}

}

/// @nodoc


class SignatureStatusDto_Verified extends SignatureStatusDto {
  const SignatureStatusDto_Verified(): super._();
  






@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is SignatureStatusDto_Verified);
}


@override
int get hashCode => runtimeType.hashCode;

@override
String toString() {
    return 'SignatureStatusDto.verified()';
}


}




/// @nodoc


class SignatureStatusDto_Missing extends SignatureStatusDto {
  const SignatureStatusDto_Missing(): super._();
  






@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is SignatureStatusDto_Missing);
}


@override
int get hashCode => runtimeType.hashCode;

@override
String toString() {
    return 'SignatureStatusDto.missing()';
}


}




/// @nodoc


class SignatureStatusDto_Invalid extends SignatureStatusDto {
  const SignatureStatusDto_Invalid({required this.reason}): super._();
  

 final  String reason;

/// Create a copy of SignatureStatusDto
/// with the given fields replaced by the non-null parameter values.
@JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$SignatureStatusDto_InvalidCopyWith<SignatureStatusDto_Invalid> get copyWith => _$SignatureStatusDto_InvalidCopyWithImpl<SignatureStatusDto_Invalid>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is SignatureStatusDto_Invalid&&(identical(other.reason, reason) || other.reason == reason));
}


@override
int get hashCode {
    return Object.hash(runtimeType,reason);
}

@override
String toString() {
    return 'SignatureStatusDto.invalid(reason: $reason)';
}


}

/// @nodoc
abstract mixin class $SignatureStatusDto_InvalidCopyWith<$Res> implements $SignatureStatusDtoCopyWith<$Res> {
  factory $SignatureStatusDto_InvalidCopyWith(SignatureStatusDto_Invalid value, $Res Function(SignatureStatusDto_Invalid) _then) = _$SignatureStatusDto_InvalidCopyWithImpl;
@useResult
$Res call({
 String reason
});




}
/// @nodoc
class _$SignatureStatusDto_InvalidCopyWithImpl<$Res>
    implements $SignatureStatusDto_InvalidCopyWith<$Res> {
  _$SignatureStatusDto_InvalidCopyWithImpl(this._self, this._then);

  final SignatureStatusDto_Invalid _self;
  final $Res Function(SignatureStatusDto_Invalid) _then;

/// Create a copy of SignatureStatusDto
/// with the given fields replaced by the non-null parameter values.
@pragma('vm:prefer-inline') $Res call({Object? reason = null,}) {
  return _then(SignatureStatusDto_Invalid(
reason: null == reason ? _self.reason : reason // ignore: cast_nullable_to_non_nullable
as String,
  ));
}


}

/// @nodoc
mixin _$UsernameGenOptionsDto {





@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is UsernameGenOptionsDto);
}


@override
int get hashCode => runtimeType.hashCode;

@override
String toString() {
    return 'UsernameGenOptionsDto()';
}


}

/// @nodoc
class $UsernameGenOptionsDtoCopyWith<$Res>  {
$UsernameGenOptionsDtoCopyWith(UsernameGenOptionsDto _, $Res Function(UsernameGenOptionsDto) __);
}


/// Adds pattern-matching-related methods to [UsernameGenOptionsDto].
extension UsernameGenOptionsDtoPatterns on UsernameGenOptionsDto {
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

@optionalTypeArgs TResult maybeMap<TResult extends Object?>({TResult Function( UsernameGenOptionsDto_PlusAddressedEmail value)?  plusAddressedEmail,TResult Function( UsernameGenOptionsDto_CatchAllEmail value)?  catchAllEmail,TResult Function( UsernameGenOptionsDto_RandomWord value)?  randomWord,required TResult orElse(),}){
final _that = this;
switch (_that) {
case UsernameGenOptionsDto_PlusAddressedEmail() when plusAddressedEmail != null:
return plusAddressedEmail(_that);case UsernameGenOptionsDto_CatchAllEmail() when catchAllEmail != null:
return catchAllEmail(_that);case UsernameGenOptionsDto_RandomWord() when randomWord != null:
return randomWord(_that);case _:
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

@optionalTypeArgs TResult map<TResult extends Object?>({required TResult Function( UsernameGenOptionsDto_PlusAddressedEmail value)  plusAddressedEmail,required TResult Function( UsernameGenOptionsDto_CatchAllEmail value)  catchAllEmail,required TResult Function( UsernameGenOptionsDto_RandomWord value)  randomWord,}){
final _that = this;
switch (_that) {
case UsernameGenOptionsDto_PlusAddressedEmail():
return plusAddressedEmail(_that);case UsernameGenOptionsDto_CatchAllEmail():
return catchAllEmail(_that);case UsernameGenOptionsDto_RandomWord():
return randomWord(_that);}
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

@optionalTypeArgs TResult? mapOrNull<TResult extends Object?>({TResult? Function( UsernameGenOptionsDto_PlusAddressedEmail value)?  plusAddressedEmail,TResult? Function( UsernameGenOptionsDto_CatchAllEmail value)?  catchAllEmail,TResult? Function( UsernameGenOptionsDto_RandomWord value)?  randomWord,}){
final _that = this;
switch (_that) {
case UsernameGenOptionsDto_PlusAddressedEmail() when plusAddressedEmail != null:
return plusAddressedEmail(_that);case UsernameGenOptionsDto_CatchAllEmail() when catchAllEmail != null:
return catchAllEmail(_that);case UsernameGenOptionsDto_RandomWord() when randomWord != null:
return randomWord(_that);case _:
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

@optionalTypeArgs TResult maybeWhen<TResult extends Object?>({TResult Function( String baseEmail)?  plusAddressedEmail,TResult Function( String domain)?  catchAllEmail,TResult Function( bool includeNumber)?  randomWord,required TResult orElse(),}) {final _that = this;
switch (_that) {
case UsernameGenOptionsDto_PlusAddressedEmail() when plusAddressedEmail != null:
return plusAddressedEmail(_that.baseEmail);case UsernameGenOptionsDto_CatchAllEmail() when catchAllEmail != null:
return catchAllEmail(_that.domain);case UsernameGenOptionsDto_RandomWord() when randomWord != null:
return randomWord(_that.includeNumber);case _:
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

@optionalTypeArgs TResult when<TResult extends Object?>({required TResult Function( String baseEmail)  plusAddressedEmail,required TResult Function( String domain)  catchAllEmail,required TResult Function( bool includeNumber)  randomWord,}) {final _that = this;
switch (_that) {
case UsernameGenOptionsDto_PlusAddressedEmail():
return plusAddressedEmail(_that.baseEmail);case UsernameGenOptionsDto_CatchAllEmail():
return catchAllEmail(_that.domain);case UsernameGenOptionsDto_RandomWord():
return randomWord(_that.includeNumber);}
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

@optionalTypeArgs TResult? whenOrNull<TResult extends Object?>({TResult? Function( String baseEmail)?  plusAddressedEmail,TResult? Function( String domain)?  catchAllEmail,TResult? Function( bool includeNumber)?  randomWord,}) {final _that = this;
switch (_that) {
case UsernameGenOptionsDto_PlusAddressedEmail() when plusAddressedEmail != null:
return plusAddressedEmail(_that.baseEmail);case UsernameGenOptionsDto_CatchAllEmail() when catchAllEmail != null:
return catchAllEmail(_that.domain);case UsernameGenOptionsDto_RandomWord() when randomWord != null:
return randomWord(_that.includeNumber);case _:
  return null;

}
}

}

/// @nodoc


class UsernameGenOptionsDto_PlusAddressedEmail extends UsernameGenOptionsDto {
  const UsernameGenOptionsDto_PlusAddressedEmail({required this.baseEmail}): super._();
  

 final  String baseEmail;

/// Create a copy of UsernameGenOptionsDto
/// with the given fields replaced by the non-null parameter values.
@JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$UsernameGenOptionsDto_PlusAddressedEmailCopyWith<UsernameGenOptionsDto_PlusAddressedEmail> get copyWith => _$UsernameGenOptionsDto_PlusAddressedEmailCopyWithImpl<UsernameGenOptionsDto_PlusAddressedEmail>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is UsernameGenOptionsDto_PlusAddressedEmail&&(identical(other.baseEmail, baseEmail) || other.baseEmail == baseEmail));
}


@override
int get hashCode {
    return Object.hash(runtimeType,baseEmail);
}

@override
String toString() {
    return 'UsernameGenOptionsDto.plusAddressedEmail(baseEmail: $baseEmail)';
}


}

/// @nodoc
abstract mixin class $UsernameGenOptionsDto_PlusAddressedEmailCopyWith<$Res> implements $UsernameGenOptionsDtoCopyWith<$Res> {
  factory $UsernameGenOptionsDto_PlusAddressedEmailCopyWith(UsernameGenOptionsDto_PlusAddressedEmail value, $Res Function(UsernameGenOptionsDto_PlusAddressedEmail) _then) = _$UsernameGenOptionsDto_PlusAddressedEmailCopyWithImpl;
@useResult
$Res call({
 String baseEmail
});




}
/// @nodoc
class _$UsernameGenOptionsDto_PlusAddressedEmailCopyWithImpl<$Res>
    implements $UsernameGenOptionsDto_PlusAddressedEmailCopyWith<$Res> {
  _$UsernameGenOptionsDto_PlusAddressedEmailCopyWithImpl(this._self, this._then);

  final UsernameGenOptionsDto_PlusAddressedEmail _self;
  final $Res Function(UsernameGenOptionsDto_PlusAddressedEmail) _then;

/// Create a copy of UsernameGenOptionsDto
/// with the given fields replaced by the non-null parameter values.
@pragma('vm:prefer-inline') $Res call({Object? baseEmail = null,}) {
  return _then(UsernameGenOptionsDto_PlusAddressedEmail(
baseEmail: null == baseEmail ? _self.baseEmail : baseEmail // ignore: cast_nullable_to_non_nullable
as String,
  ));
}


}

/// @nodoc


class UsernameGenOptionsDto_CatchAllEmail extends UsernameGenOptionsDto {
  const UsernameGenOptionsDto_CatchAllEmail({required this.domain}): super._();
  

 final  String domain;

/// Create a copy of UsernameGenOptionsDto
/// with the given fields replaced by the non-null parameter values.
@JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$UsernameGenOptionsDto_CatchAllEmailCopyWith<UsernameGenOptionsDto_CatchAllEmail> get copyWith => _$UsernameGenOptionsDto_CatchAllEmailCopyWithImpl<UsernameGenOptionsDto_CatchAllEmail>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is UsernameGenOptionsDto_CatchAllEmail&&(identical(other.domain, domain) || other.domain == domain));
}


@override
int get hashCode {
    return Object.hash(runtimeType,domain);
}

@override
String toString() {
    return 'UsernameGenOptionsDto.catchAllEmail(domain: $domain)';
}


}

/// @nodoc
abstract mixin class $UsernameGenOptionsDto_CatchAllEmailCopyWith<$Res> implements $UsernameGenOptionsDtoCopyWith<$Res> {
  factory $UsernameGenOptionsDto_CatchAllEmailCopyWith(UsernameGenOptionsDto_CatchAllEmail value, $Res Function(UsernameGenOptionsDto_CatchAllEmail) _then) = _$UsernameGenOptionsDto_CatchAllEmailCopyWithImpl;
@useResult
$Res call({
 String domain
});




}
/// @nodoc
class _$UsernameGenOptionsDto_CatchAllEmailCopyWithImpl<$Res>
    implements $UsernameGenOptionsDto_CatchAllEmailCopyWith<$Res> {
  _$UsernameGenOptionsDto_CatchAllEmailCopyWithImpl(this._self, this._then);

  final UsernameGenOptionsDto_CatchAllEmail _self;
  final $Res Function(UsernameGenOptionsDto_CatchAllEmail) _then;

/// Create a copy of UsernameGenOptionsDto
/// with the given fields replaced by the non-null parameter values.
@pragma('vm:prefer-inline') $Res call({Object? domain = null,}) {
  return _then(UsernameGenOptionsDto_CatchAllEmail(
domain: null == domain ? _self.domain : domain // ignore: cast_nullable_to_non_nullable
as String,
  ));
}


}

/// @nodoc


class UsernameGenOptionsDto_RandomWord extends UsernameGenOptionsDto {
  const UsernameGenOptionsDto_RandomWord({required this.includeNumber}): super._();
  

 final  bool includeNumber;

/// Create a copy of UsernameGenOptionsDto
/// with the given fields replaced by the non-null parameter values.
@JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$UsernameGenOptionsDto_RandomWordCopyWith<UsernameGenOptionsDto_RandomWord> get copyWith => _$UsernameGenOptionsDto_RandomWordCopyWithImpl<UsernameGenOptionsDto_RandomWord>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is UsernameGenOptionsDto_RandomWord&&(identical(other.includeNumber, includeNumber) || other.includeNumber == includeNumber));
}


@override
int get hashCode {
    return Object.hash(runtimeType,includeNumber);
}

@override
String toString() {
    return 'UsernameGenOptionsDto.randomWord(includeNumber: $includeNumber)';
}


}

/// @nodoc
abstract mixin class $UsernameGenOptionsDto_RandomWordCopyWith<$Res> implements $UsernameGenOptionsDtoCopyWith<$Res> {
  factory $UsernameGenOptionsDto_RandomWordCopyWith(UsernameGenOptionsDto_RandomWord value, $Res Function(UsernameGenOptionsDto_RandomWord) _then) = _$UsernameGenOptionsDto_RandomWordCopyWithImpl;
@useResult
$Res call({
 bool includeNumber
});




}
/// @nodoc
class _$UsernameGenOptionsDto_RandomWordCopyWithImpl<$Res>
    implements $UsernameGenOptionsDto_RandomWordCopyWith<$Res> {
  _$UsernameGenOptionsDto_RandomWordCopyWithImpl(this._self, this._then);

  final UsernameGenOptionsDto_RandomWord _self;
  final $Res Function(UsernameGenOptionsDto_RandomWord) _then;

/// Create a copy of UsernameGenOptionsDto
/// with the given fields replaced by the non-null parameter values.
@pragma('vm:prefer-inline') $Res call({Object? includeNumber = null,}) {
  return _then(UsernameGenOptionsDto_RandomWord(
includeNumber: null == includeNumber ? _self.includeNumber : includeNumber // ignore: cast_nullable_to_non_nullable
as bool,
  ));
}


}

// dart format on
