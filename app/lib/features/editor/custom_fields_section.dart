import 'package:material_ui/material_ui.dart';

import '../../bridge/models.dart';
import '../../l10n/app_localizations.dart';
import '../../theme/desktop_theme.dart';

/// Mutable editor draft state for a single custom field entry.
class CustomFieldDraft {
  CustomFieldDraft({
    required this.fieldType,
    String name = '',
    String value = '',
    int? linkedId,
  })  : nameController = TextEditingController(text: name),
        valueController = TextEditingController(text: value),
        linkedIdController =
            TextEditingController(text: linkedId?.toString() ?? ''),
        revealed = false;

  int fieldType;
  final TextEditingController nameController;
  final TextEditingController valueController;
  final TextEditingController linkedIdController;
  bool revealed;

  void dispose() {
    nameController.dispose();
    valueController.dispose();
    linkedIdController.dispose();
  }
}

/// Editable custom fields section card rendered inside `ItemEditorPane`.
class CustomFieldsSection extends StatelessWidget {
  const CustomFieldsSection({
    super.key,
    required this.fields,
    required this.canEdit,
    this.hidePasswords = false,
    required this.onAddField,
    required this.onFieldTypeChanged,
    required this.onBooleanChanged,
    required this.onToggleReveal,
    required this.onMoveField,
    required this.onRemoveField,
  });

  final List<CustomFieldDraft> fields;
  final bool canEdit;
  final bool hidePasswords;
  final VoidCallback onAddField;
  final void Function(int index, int fieldType) onFieldTypeChanged;
  final void Function(int index, bool value) onBooleanChanged;
  final ValueChanged<int> onToggleReveal;
  final void Function(int from, int to) onMoveField;
  final ValueChanged<int> onRemoveField;

  @override
  Widget build(BuildContext context) {
    final l10n = AppLocalizations.of(context);
    final scheme = Theme.of(context).colorScheme;
    return Card(
      margin: EdgeInsets.zero,
      child: Padding(
        padding: const EdgeInsets.all(14),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Row(
              mainAxisAlignment: MainAxisAlignment.spaceBetween,
              children: [
                Expanded(
                  child: Text(
                    l10n.customFields,
                    maxLines: 1,
                    overflow: TextOverflow.ellipsis,
                    style: Theme.of(context).textTheme.titleSmall?.copyWith(
                          fontWeight: FontWeight.w600,
                        ),
                  ),
                ),
                TextButton.icon(
                  key: const Key('editor_add_custom_field_button'),
                  onPressed: canEdit ? onAddField : null,
                  icon: const Icon(Icons.add, size: 16),
                  label: Text(l10n.addField),
                ),
              ],
            ),
            if (fields.isEmpty)
              Text(
                l10n.noCustomFields,
                style: Theme.of(context).textTheme.bodySmall?.copyWith(
                      color: scheme.onSurfaceVariant,
                    ),
              )
            else
              for (var i = 0; i < fields.length; i++)
                _buildRow(context, fields[i], i),
          ],
        ),
      ),
    );
  }

  Widget _buildRow(
    BuildContext context,
    CustomFieldDraft field,
    int index,
  ) {
    final l10n = AppLocalizations.of(context);
    return Padding(
      padding: const EdgeInsets.only(top: 8),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.center,
        children: [
          SizedBox(
            width: 112,
            child: InputDecorator(
              decoration: InputDecoration(
                labelText: l10n.fieldTypeShort,
                contentPadding:
                    const EdgeInsets.symmetric(horizontal: 8, vertical: 2),
              ),
              child: DropdownButtonHideUnderline(
                child: DropdownButton<int>(
                  key: Key('editor_custom_field_type_$index'),
                  isExpanded: true,
                  isDense: true,
                  value: field.fieldType,
                  onChanged: canEdit
                      ? (value) {
                          if (value != null) {
                            onFieldTypeChanged(index, value);
                          }
                        }
                      : null,
                  items: [
                    DropdownMenuItem<int>(
                      key: const Key('custom_field_type_option_0'),
                      value: CustomFieldType.text,
                      child: Text(l10n.customFieldText),
                    ),
                    DropdownMenuItem<int>(
                      key: const Key('custom_field_type_option_1'),
                      value: CustomFieldType.hidden,
                      child: Text(l10n.customFieldHidden),
                    ),
                    DropdownMenuItem<int>(
                      key: const Key('custom_field_type_option_2'),
                      value: CustomFieldType.boolean,
                      child: Text(l10n.customFieldBoolean),
                    ),
                    DropdownMenuItem<int>(
                      key: const Key('custom_field_type_option_3'),
                      value: CustomFieldType.linked,
                      child: Text(l10n.customFieldLinked),
                    ),
                    if (field.fieldType < CustomFieldType.text ||
                        field.fieldType > CustomFieldType.linked)
                      DropdownMenuItem<int>(
                        key: Key('custom_field_type_option_${field.fieldType}'),
                        value: field.fieldType,
                        child: Text(l10n.customFieldUnknown(field.fieldType)),
                      ),
                  ],
                ),
              ),
            ),
          ),
          const SizedBox(width: 8),
          Expanded(
            flex: 2,
            child: TextField(
              key: Key('editor_custom_field_name_$index'),
              controller: field.nameController,
              enabled: canEdit,
              decoration: InputDecoration(labelText: l10n.fieldNameShort),
            ),
          ),
          const SizedBox(width: 8),
          Expanded(
            flex: 3,
            child: switch (field.fieldType) {
              CustomFieldType.boolean => SwitchListTile(
                  key: Key('editor_custom_field_value_$index'),
                  dense: true,
                  contentPadding: EdgeInsets.zero,
                  title: Text(
                    field.valueController.text == 'true'
                        ? l10n.trueLabel
                        : l10n.falseLabel,
                  ),
                  value: field.valueController.text == 'true',
                  onChanged: canEdit ? (v) => onBooleanChanged(index, v) : null,
                ),
              CustomFieldType.linked => TextField(
                  key: Key('editor_custom_field_value_$index'),
                  controller: field.linkedIdController,
                  enabled: canEdit,
                  keyboardType: TextInputType.number,
                  decoration: InputDecoration(labelText: l10n.linkedIdLabel),
                ),
              _ => TextField(
                  key: Key('editor_custom_field_value_$index'),
                  controller: field.valueController,
                  enabled: canEdit,
                  obscureText: field.fieldType == CustomFieldType.hidden &&
                      (hidePasswords || !field.revealed),
                  enableSuggestions: field.fieldType != CustomFieldType.hidden,
                  autocorrect: field.fieldType != CustomFieldType.hidden,
                  style: field.fieldType == CustomFieldType.hidden
                      ? FreshWardenTheme.monospace(context)
                      : null,
                  decoration: InputDecoration(
                    labelText: l10n.editorCustomFieldValue,
                    suffixIcon: field.fieldType == CustomFieldType.hidden
                        ? IconButton(
                            tooltip: (!hidePasswords && field.revealed)
                                ? l10n.hideValue
                                : l10n.showValue,
                            onPressed: hidePasswords
                                ? null
                                : () => onToggleReveal(index),
                            icon: Icon(
                              (!hidePasswords && field.revealed)
                                  ? Icons.visibility_off_outlined
                                  : Icons.visibility_outlined,
                              size: 16,
                            ),
                          )
                        : null,
                  ),
                ),
            },
          ),
          IconButton(
            key: Key('editor_custom_field_move_up_$index'),
            tooltip: l10n.moveUp,
            constraints: const BoxConstraints(minWidth: 28, minHeight: 28),
            padding: EdgeInsets.zero,
            onPressed:
                canEdit && index > 0 ? () => onMoveField(index, index - 1) : null,
            icon: const Icon(Icons.arrow_upward, size: 16),
          ),
          IconButton(
            key: Key('editor_custom_field_move_down_$index'),
            tooltip: l10n.moveDown,
            constraints: const BoxConstraints(minWidth: 28, minHeight: 28),
            padding: EdgeInsets.zero,
            onPressed: canEdit && index < fields.length - 1
                ? () => onMoveField(index, index + 1)
                : null,
            icon: const Icon(Icons.arrow_downward, size: 16),
          ),
          IconButton(
            key: Key('editor_custom_field_remove_$index'),
            tooltip: l10n.removeField,
            constraints: const BoxConstraints(minWidth: 28, minHeight: 28),
            padding: EdgeInsets.zero,
            onPressed: canEdit ? () => onRemoveField(index) : null,
            icon: const Icon(Icons.delete_outline, size: 16),
          ),
        ],
      ),
    );
  }
}
