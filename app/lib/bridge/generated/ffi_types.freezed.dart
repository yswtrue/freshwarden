// GENERATED CODE - DO NOT MODIFY BY HAND
// coverage:ignore-file
// ignore_for_file: type=lint, type=warning, deprecated_member_use, deprecated_member_use_from_same_package
// ignore_for_file: unused_element, deprecated_member_use, deprecated_member_use_from_same_package, use_function_type_syntax_for_parameters, unnecessary_const, avoid_init_to_null, invalid_override_different_default_values_named, prefer_expression_function_bodies, annotate_overrides, invalid_annotation_target, unnecessary_question_mark

part of 'ffi_types.dart';

// **************************************************************************
// FreezedGenerator
// **************************************************************************

// GENERATED CODE - DO NOT MODIFY BY HAND
// dart format off
T _$identity<T>(T value) => value;
/// @nodoc
mixin _$VaultItemDataFfi {

 Object get field0;



@override
bool operator ==(Object other) {
  final _this = this as VaultItemDataFfi;
  return identical(this, other) || (other.runtimeType == runtimeType&&other is VaultItemDataFfi&&const DeepCollectionEquality().equals(other.field0, _this.field0));
}


@override
int get hashCode {
  final _this = this as VaultItemDataFfi;
  return Object.hash(runtimeType,const DeepCollectionEquality().hash(_this.field0));
}

@override
String toString() {
  final _this = this as VaultItemDataFfi;
  return 'VaultItemDataFfi(field0: ${_this.field0})';
}


}

/// @nodoc
class $VaultItemDataFfiCopyWith<$Res>  {
$VaultItemDataFfiCopyWith(VaultItemDataFfi _, $Res Function(VaultItemDataFfi) __);
}


/// Adds pattern-matching-related methods to [VaultItemDataFfi].
extension VaultItemDataFfiPatterns on VaultItemDataFfi {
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

@optionalTypeArgs TResult maybeMap<TResult extends Object?>({TResult Function( VaultItemDataFfi_Login value)?  login,TResult Function( VaultItemDataFfi_SecureNote value)?  secureNote,TResult Function( VaultItemDataFfi_Card value)?  card,TResult Function( VaultItemDataFfi_Identity value)?  identity,TResult Function( VaultItemDataFfi_SshKey value)?  sshKey,TResult Function( VaultItemDataFfi_BankAccount value)?  bankAccount,TResult Function( VaultItemDataFfi_DriversLicense value)?  driversLicense,TResult Function( VaultItemDataFfi_Passport value)?  passport,required TResult orElse(),}){
final _that = this;
switch (_that) {
case VaultItemDataFfi_Login() when login != null:
return login(_that);case VaultItemDataFfi_SecureNote() when secureNote != null:
return secureNote(_that);case VaultItemDataFfi_Card() when card != null:
return card(_that);case VaultItemDataFfi_Identity() when identity != null:
return identity(_that);case VaultItemDataFfi_SshKey() when sshKey != null:
return sshKey(_that);case VaultItemDataFfi_BankAccount() when bankAccount != null:
return bankAccount(_that);case VaultItemDataFfi_DriversLicense() when driversLicense != null:
return driversLicense(_that);case VaultItemDataFfi_Passport() when passport != null:
return passport(_that);case _:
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

@optionalTypeArgs TResult map<TResult extends Object?>({required TResult Function( VaultItemDataFfi_Login value)  login,required TResult Function( VaultItemDataFfi_SecureNote value)  secureNote,required TResult Function( VaultItemDataFfi_Card value)  card,required TResult Function( VaultItemDataFfi_Identity value)  identity,required TResult Function( VaultItemDataFfi_SshKey value)  sshKey,required TResult Function( VaultItemDataFfi_BankAccount value)  bankAccount,required TResult Function( VaultItemDataFfi_DriversLicense value)  driversLicense,required TResult Function( VaultItemDataFfi_Passport value)  passport,}){
final _that = this;
switch (_that) {
case VaultItemDataFfi_Login():
return login(_that);case VaultItemDataFfi_SecureNote():
return secureNote(_that);case VaultItemDataFfi_Card():
return card(_that);case VaultItemDataFfi_Identity():
return identity(_that);case VaultItemDataFfi_SshKey():
return sshKey(_that);case VaultItemDataFfi_BankAccount():
return bankAccount(_that);case VaultItemDataFfi_DriversLicense():
return driversLicense(_that);case VaultItemDataFfi_Passport():
return passport(_that);}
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

@optionalTypeArgs TResult? mapOrNull<TResult extends Object?>({TResult? Function( VaultItemDataFfi_Login value)?  login,TResult? Function( VaultItemDataFfi_SecureNote value)?  secureNote,TResult? Function( VaultItemDataFfi_Card value)?  card,TResult? Function( VaultItemDataFfi_Identity value)?  identity,TResult? Function( VaultItemDataFfi_SshKey value)?  sshKey,TResult? Function( VaultItemDataFfi_BankAccount value)?  bankAccount,TResult? Function( VaultItemDataFfi_DriversLicense value)?  driversLicense,TResult? Function( VaultItemDataFfi_Passport value)?  passport,}){
final _that = this;
switch (_that) {
case VaultItemDataFfi_Login() when login != null:
return login(_that);case VaultItemDataFfi_SecureNote() when secureNote != null:
return secureNote(_that);case VaultItemDataFfi_Card() when card != null:
return card(_that);case VaultItemDataFfi_Identity() when identity != null:
return identity(_that);case VaultItemDataFfi_SshKey() when sshKey != null:
return sshKey(_that);case VaultItemDataFfi_BankAccount() when bankAccount != null:
return bankAccount(_that);case VaultItemDataFfi_DriversLicense() when driversLicense != null:
return driversLicense(_that);case VaultItemDataFfi_Passport() when passport != null:
return passport(_that);case _:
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

@optionalTypeArgs TResult maybeWhen<TResult extends Object?>({TResult Function( LoginDataFfi field0)?  login,TResult Function( SecureNoteDataDto field0)?  secureNote,TResult Function( CardDataFfi field0)?  card,TResult Function( IdentityDataFfi field0)?  identity,TResult Function( SshKeyDataFfi field0)?  sshKey,TResult Function( BankAccountDataFfi field0)?  bankAccount,TResult Function( DriversLicenseDataFfi field0)?  driversLicense,TResult Function( PassportDataFfi field0)?  passport,required TResult orElse(),}) {final _that = this;
switch (_that) {
case VaultItemDataFfi_Login() when login != null:
return login(_that.field0);case VaultItemDataFfi_SecureNote() when secureNote != null:
return secureNote(_that.field0);case VaultItemDataFfi_Card() when card != null:
return card(_that.field0);case VaultItemDataFfi_Identity() when identity != null:
return identity(_that.field0);case VaultItemDataFfi_SshKey() when sshKey != null:
return sshKey(_that.field0);case VaultItemDataFfi_BankAccount() when bankAccount != null:
return bankAccount(_that.field0);case VaultItemDataFfi_DriversLicense() when driversLicense != null:
return driversLicense(_that.field0);case VaultItemDataFfi_Passport() when passport != null:
return passport(_that.field0);case _:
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

@optionalTypeArgs TResult when<TResult extends Object?>({required TResult Function( LoginDataFfi field0)  login,required TResult Function( SecureNoteDataDto field0)  secureNote,required TResult Function( CardDataFfi field0)  card,required TResult Function( IdentityDataFfi field0)  identity,required TResult Function( SshKeyDataFfi field0)  sshKey,required TResult Function( BankAccountDataFfi field0)  bankAccount,required TResult Function( DriversLicenseDataFfi field0)  driversLicense,required TResult Function( PassportDataFfi field0)  passport,}) {final _that = this;
switch (_that) {
case VaultItemDataFfi_Login():
return login(_that.field0);case VaultItemDataFfi_SecureNote():
return secureNote(_that.field0);case VaultItemDataFfi_Card():
return card(_that.field0);case VaultItemDataFfi_Identity():
return identity(_that.field0);case VaultItemDataFfi_SshKey():
return sshKey(_that.field0);case VaultItemDataFfi_BankAccount():
return bankAccount(_that.field0);case VaultItemDataFfi_DriversLicense():
return driversLicense(_that.field0);case VaultItemDataFfi_Passport():
return passport(_that.field0);}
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

@optionalTypeArgs TResult? whenOrNull<TResult extends Object?>({TResult? Function( LoginDataFfi field0)?  login,TResult? Function( SecureNoteDataDto field0)?  secureNote,TResult? Function( CardDataFfi field0)?  card,TResult? Function( IdentityDataFfi field0)?  identity,TResult? Function( SshKeyDataFfi field0)?  sshKey,TResult? Function( BankAccountDataFfi field0)?  bankAccount,TResult? Function( DriversLicenseDataFfi field0)?  driversLicense,TResult? Function( PassportDataFfi field0)?  passport,}) {final _that = this;
switch (_that) {
case VaultItemDataFfi_Login() when login != null:
return login(_that.field0);case VaultItemDataFfi_SecureNote() when secureNote != null:
return secureNote(_that.field0);case VaultItemDataFfi_Card() when card != null:
return card(_that.field0);case VaultItemDataFfi_Identity() when identity != null:
return identity(_that.field0);case VaultItemDataFfi_SshKey() when sshKey != null:
return sshKey(_that.field0);case VaultItemDataFfi_BankAccount() when bankAccount != null:
return bankAccount(_that.field0);case VaultItemDataFfi_DriversLicense() when driversLicense != null:
return driversLicense(_that.field0);case VaultItemDataFfi_Passport() when passport != null:
return passport(_that.field0);case _:
  return null;

}
}

}

/// @nodoc


class VaultItemDataFfi_Login extends VaultItemDataFfi {
  const VaultItemDataFfi_Login(this.field0): super._();
  

@override final  LoginDataFfi field0;

/// Create a copy of VaultItemDataFfi
/// with the given fields replaced by the non-null parameter values.
@JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$VaultItemDataFfi_LoginCopyWith<VaultItemDataFfi_Login> get copyWith => _$VaultItemDataFfi_LoginCopyWithImpl<VaultItemDataFfi_Login>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is VaultItemDataFfi_Login&&(identical(other.field0, field0) || other.field0 == field0));
}


@override
int get hashCode {
    return Object.hash(runtimeType,field0);
}

@override
String toString() {
    return 'VaultItemDataFfi.login(field0: $field0)';
}


}

/// @nodoc
abstract mixin class $VaultItemDataFfi_LoginCopyWith<$Res> implements $VaultItemDataFfiCopyWith<$Res> {
  factory $VaultItemDataFfi_LoginCopyWith(VaultItemDataFfi_Login value, $Res Function(VaultItemDataFfi_Login) _then) = _$VaultItemDataFfi_LoginCopyWithImpl;
@useResult
$Res call({
 LoginDataFfi field0
});




}
/// @nodoc
class _$VaultItemDataFfi_LoginCopyWithImpl<$Res>
    implements $VaultItemDataFfi_LoginCopyWith<$Res> {
  _$VaultItemDataFfi_LoginCopyWithImpl(this._self, this._then);

  final VaultItemDataFfi_Login _self;
  final $Res Function(VaultItemDataFfi_Login) _then;

/// Create a copy of VaultItemDataFfi
/// with the given fields replaced by the non-null parameter values.
@pragma('vm:prefer-inline') $Res call({Object? field0 = null,}) {
  return _then(VaultItemDataFfi_Login(
null == field0 ? _self.field0 : field0 // ignore: cast_nullable_to_non_nullable
as LoginDataFfi,
  ));
}


}

/// @nodoc


class VaultItemDataFfi_SecureNote extends VaultItemDataFfi {
  const VaultItemDataFfi_SecureNote(this.field0): super._();
  

@override final  SecureNoteDataDto field0;

/// Create a copy of VaultItemDataFfi
/// with the given fields replaced by the non-null parameter values.
@JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$VaultItemDataFfi_SecureNoteCopyWith<VaultItemDataFfi_SecureNote> get copyWith => _$VaultItemDataFfi_SecureNoteCopyWithImpl<VaultItemDataFfi_SecureNote>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is VaultItemDataFfi_SecureNote&&(identical(other.field0, field0) || other.field0 == field0));
}


@override
int get hashCode {
    return Object.hash(runtimeType,field0);
}

@override
String toString() {
    return 'VaultItemDataFfi.secureNote(field0: $field0)';
}


}

/// @nodoc
abstract mixin class $VaultItemDataFfi_SecureNoteCopyWith<$Res> implements $VaultItemDataFfiCopyWith<$Res> {
  factory $VaultItemDataFfi_SecureNoteCopyWith(VaultItemDataFfi_SecureNote value, $Res Function(VaultItemDataFfi_SecureNote) _then) = _$VaultItemDataFfi_SecureNoteCopyWithImpl;
@useResult
$Res call({
 SecureNoteDataDto field0
});




}
/// @nodoc
class _$VaultItemDataFfi_SecureNoteCopyWithImpl<$Res>
    implements $VaultItemDataFfi_SecureNoteCopyWith<$Res> {
  _$VaultItemDataFfi_SecureNoteCopyWithImpl(this._self, this._then);

  final VaultItemDataFfi_SecureNote _self;
  final $Res Function(VaultItemDataFfi_SecureNote) _then;

/// Create a copy of VaultItemDataFfi
/// with the given fields replaced by the non-null parameter values.
@pragma('vm:prefer-inline') $Res call({Object? field0 = null,}) {
  return _then(VaultItemDataFfi_SecureNote(
null == field0 ? _self.field0 : field0 // ignore: cast_nullable_to_non_nullable
as SecureNoteDataDto,
  ));
}


}

/// @nodoc


class VaultItemDataFfi_Card extends VaultItemDataFfi {
  const VaultItemDataFfi_Card(this.field0): super._();
  

@override final  CardDataFfi field0;

/// Create a copy of VaultItemDataFfi
/// with the given fields replaced by the non-null parameter values.
@JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$VaultItemDataFfi_CardCopyWith<VaultItemDataFfi_Card> get copyWith => _$VaultItemDataFfi_CardCopyWithImpl<VaultItemDataFfi_Card>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is VaultItemDataFfi_Card&&(identical(other.field0, field0) || other.field0 == field0));
}


@override
int get hashCode {
    return Object.hash(runtimeType,field0);
}

@override
String toString() {
    return 'VaultItemDataFfi.card(field0: $field0)';
}


}

/// @nodoc
abstract mixin class $VaultItemDataFfi_CardCopyWith<$Res> implements $VaultItemDataFfiCopyWith<$Res> {
  factory $VaultItemDataFfi_CardCopyWith(VaultItemDataFfi_Card value, $Res Function(VaultItemDataFfi_Card) _then) = _$VaultItemDataFfi_CardCopyWithImpl;
@useResult
$Res call({
 CardDataFfi field0
});




}
/// @nodoc
class _$VaultItemDataFfi_CardCopyWithImpl<$Res>
    implements $VaultItemDataFfi_CardCopyWith<$Res> {
  _$VaultItemDataFfi_CardCopyWithImpl(this._self, this._then);

  final VaultItemDataFfi_Card _self;
  final $Res Function(VaultItemDataFfi_Card) _then;

/// Create a copy of VaultItemDataFfi
/// with the given fields replaced by the non-null parameter values.
@pragma('vm:prefer-inline') $Res call({Object? field0 = null,}) {
  return _then(VaultItemDataFfi_Card(
null == field0 ? _self.field0 : field0 // ignore: cast_nullable_to_non_nullable
as CardDataFfi,
  ));
}


}

/// @nodoc


class VaultItemDataFfi_Identity extends VaultItemDataFfi {
  const VaultItemDataFfi_Identity(this.field0): super._();
  

@override final  IdentityDataFfi field0;

/// Create a copy of VaultItemDataFfi
/// with the given fields replaced by the non-null parameter values.
@JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$VaultItemDataFfi_IdentityCopyWith<VaultItemDataFfi_Identity> get copyWith => _$VaultItemDataFfi_IdentityCopyWithImpl<VaultItemDataFfi_Identity>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is VaultItemDataFfi_Identity&&(identical(other.field0, field0) || other.field0 == field0));
}


@override
int get hashCode {
    return Object.hash(runtimeType,field0);
}

@override
String toString() {
    return 'VaultItemDataFfi.identity(field0: $field0)';
}


}

/// @nodoc
abstract mixin class $VaultItemDataFfi_IdentityCopyWith<$Res> implements $VaultItemDataFfiCopyWith<$Res> {
  factory $VaultItemDataFfi_IdentityCopyWith(VaultItemDataFfi_Identity value, $Res Function(VaultItemDataFfi_Identity) _then) = _$VaultItemDataFfi_IdentityCopyWithImpl;
@useResult
$Res call({
 IdentityDataFfi field0
});




}
/// @nodoc
class _$VaultItemDataFfi_IdentityCopyWithImpl<$Res>
    implements $VaultItemDataFfi_IdentityCopyWith<$Res> {
  _$VaultItemDataFfi_IdentityCopyWithImpl(this._self, this._then);

  final VaultItemDataFfi_Identity _self;
  final $Res Function(VaultItemDataFfi_Identity) _then;

/// Create a copy of VaultItemDataFfi
/// with the given fields replaced by the non-null parameter values.
@pragma('vm:prefer-inline') $Res call({Object? field0 = null,}) {
  return _then(VaultItemDataFfi_Identity(
null == field0 ? _self.field0 : field0 // ignore: cast_nullable_to_non_nullable
as IdentityDataFfi,
  ));
}


}

/// @nodoc


class VaultItemDataFfi_SshKey extends VaultItemDataFfi {
  const VaultItemDataFfi_SshKey(this.field0): super._();
  

@override final  SshKeyDataFfi field0;

/// Create a copy of VaultItemDataFfi
/// with the given fields replaced by the non-null parameter values.
@JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$VaultItemDataFfi_SshKeyCopyWith<VaultItemDataFfi_SshKey> get copyWith => _$VaultItemDataFfi_SshKeyCopyWithImpl<VaultItemDataFfi_SshKey>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is VaultItemDataFfi_SshKey&&(identical(other.field0, field0) || other.field0 == field0));
}


@override
int get hashCode {
    return Object.hash(runtimeType,field0);
}

@override
String toString() {
    return 'VaultItemDataFfi.sshKey(field0: $field0)';
}


}

/// @nodoc
abstract mixin class $VaultItemDataFfi_SshKeyCopyWith<$Res> implements $VaultItemDataFfiCopyWith<$Res> {
  factory $VaultItemDataFfi_SshKeyCopyWith(VaultItemDataFfi_SshKey value, $Res Function(VaultItemDataFfi_SshKey) _then) = _$VaultItemDataFfi_SshKeyCopyWithImpl;
@useResult
$Res call({
 SshKeyDataFfi field0
});




}
/// @nodoc
class _$VaultItemDataFfi_SshKeyCopyWithImpl<$Res>
    implements $VaultItemDataFfi_SshKeyCopyWith<$Res> {
  _$VaultItemDataFfi_SshKeyCopyWithImpl(this._self, this._then);

  final VaultItemDataFfi_SshKey _self;
  final $Res Function(VaultItemDataFfi_SshKey) _then;

/// Create a copy of VaultItemDataFfi
/// with the given fields replaced by the non-null parameter values.
@pragma('vm:prefer-inline') $Res call({Object? field0 = null,}) {
  return _then(VaultItemDataFfi_SshKey(
null == field0 ? _self.field0 : field0 // ignore: cast_nullable_to_non_nullable
as SshKeyDataFfi,
  ));
}


}

/// @nodoc


class VaultItemDataFfi_BankAccount extends VaultItemDataFfi {
  const VaultItemDataFfi_BankAccount(this.field0): super._();
  

@override final  BankAccountDataFfi field0;

/// Create a copy of VaultItemDataFfi
/// with the given fields replaced by the non-null parameter values.
@JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$VaultItemDataFfi_BankAccountCopyWith<VaultItemDataFfi_BankAccount> get copyWith => _$VaultItemDataFfi_BankAccountCopyWithImpl<VaultItemDataFfi_BankAccount>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is VaultItemDataFfi_BankAccount&&(identical(other.field0, field0) || other.field0 == field0));
}


@override
int get hashCode {
    return Object.hash(runtimeType,field0);
}

@override
String toString() {
    return 'VaultItemDataFfi.bankAccount(field0: $field0)';
}


}

/// @nodoc
abstract mixin class $VaultItemDataFfi_BankAccountCopyWith<$Res> implements $VaultItemDataFfiCopyWith<$Res> {
  factory $VaultItemDataFfi_BankAccountCopyWith(VaultItemDataFfi_BankAccount value, $Res Function(VaultItemDataFfi_BankAccount) _then) = _$VaultItemDataFfi_BankAccountCopyWithImpl;
@useResult
$Res call({
 BankAccountDataFfi field0
});




}
/// @nodoc
class _$VaultItemDataFfi_BankAccountCopyWithImpl<$Res>
    implements $VaultItemDataFfi_BankAccountCopyWith<$Res> {
  _$VaultItemDataFfi_BankAccountCopyWithImpl(this._self, this._then);

  final VaultItemDataFfi_BankAccount _self;
  final $Res Function(VaultItemDataFfi_BankAccount) _then;

/// Create a copy of VaultItemDataFfi
/// with the given fields replaced by the non-null parameter values.
@pragma('vm:prefer-inline') $Res call({Object? field0 = null,}) {
  return _then(VaultItemDataFfi_BankAccount(
null == field0 ? _self.field0 : field0 // ignore: cast_nullable_to_non_nullable
as BankAccountDataFfi,
  ));
}


}

/// @nodoc


class VaultItemDataFfi_DriversLicense extends VaultItemDataFfi {
  const VaultItemDataFfi_DriversLicense(this.field0): super._();
  

@override final  DriversLicenseDataFfi field0;

/// Create a copy of VaultItemDataFfi
/// with the given fields replaced by the non-null parameter values.
@JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$VaultItemDataFfi_DriversLicenseCopyWith<VaultItemDataFfi_DriversLicense> get copyWith => _$VaultItemDataFfi_DriversLicenseCopyWithImpl<VaultItemDataFfi_DriversLicense>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is VaultItemDataFfi_DriversLicense&&(identical(other.field0, field0) || other.field0 == field0));
}


@override
int get hashCode {
    return Object.hash(runtimeType,field0);
}

@override
String toString() {
    return 'VaultItemDataFfi.driversLicense(field0: $field0)';
}


}

/// @nodoc
abstract mixin class $VaultItemDataFfi_DriversLicenseCopyWith<$Res> implements $VaultItemDataFfiCopyWith<$Res> {
  factory $VaultItemDataFfi_DriversLicenseCopyWith(VaultItemDataFfi_DriversLicense value, $Res Function(VaultItemDataFfi_DriversLicense) _then) = _$VaultItemDataFfi_DriversLicenseCopyWithImpl;
@useResult
$Res call({
 DriversLicenseDataFfi field0
});




}
/// @nodoc
class _$VaultItemDataFfi_DriversLicenseCopyWithImpl<$Res>
    implements $VaultItemDataFfi_DriversLicenseCopyWith<$Res> {
  _$VaultItemDataFfi_DriversLicenseCopyWithImpl(this._self, this._then);

  final VaultItemDataFfi_DriversLicense _self;
  final $Res Function(VaultItemDataFfi_DriversLicense) _then;

/// Create a copy of VaultItemDataFfi
/// with the given fields replaced by the non-null parameter values.
@pragma('vm:prefer-inline') $Res call({Object? field0 = null,}) {
  return _then(VaultItemDataFfi_DriversLicense(
null == field0 ? _self.field0 : field0 // ignore: cast_nullable_to_non_nullable
as DriversLicenseDataFfi,
  ));
}


}

/// @nodoc


class VaultItemDataFfi_Passport extends VaultItemDataFfi {
  const VaultItemDataFfi_Passport(this.field0): super._();
  

@override final  PassportDataFfi field0;

/// Create a copy of VaultItemDataFfi
/// with the given fields replaced by the non-null parameter values.
@JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$VaultItemDataFfi_PassportCopyWith<VaultItemDataFfi_Passport> get copyWith => _$VaultItemDataFfi_PassportCopyWithImpl<VaultItemDataFfi_Passport>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is VaultItemDataFfi_Passport&&(identical(other.field0, field0) || other.field0 == field0));
}


@override
int get hashCode {
    return Object.hash(runtimeType,field0);
}

@override
String toString() {
    return 'VaultItemDataFfi.passport(field0: $field0)';
}


}

/// @nodoc
abstract mixin class $VaultItemDataFfi_PassportCopyWith<$Res> implements $VaultItemDataFfiCopyWith<$Res> {
  factory $VaultItemDataFfi_PassportCopyWith(VaultItemDataFfi_Passport value, $Res Function(VaultItemDataFfi_Passport) _then) = _$VaultItemDataFfi_PassportCopyWithImpl;
@useResult
$Res call({
 PassportDataFfi field0
});




}
/// @nodoc
class _$VaultItemDataFfi_PassportCopyWithImpl<$Res>
    implements $VaultItemDataFfi_PassportCopyWith<$Res> {
  _$VaultItemDataFfi_PassportCopyWithImpl(this._self, this._then);

  final VaultItemDataFfi_Passport _self;
  final $Res Function(VaultItemDataFfi_Passport) _then;

/// Create a copy of VaultItemDataFfi
/// with the given fields replaced by the non-null parameter values.
@pragma('vm:prefer-inline') $Res call({Object? field0 = null,}) {
  return _then(VaultItemDataFfi_Passport(
null == field0 ? _self.field0 : field0 // ignore: cast_nullable_to_non_nullable
as PassportDataFfi,
  ));
}


}

// dart format on
