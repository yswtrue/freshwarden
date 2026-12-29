#include "my_application.h"

#include <cstring>
#include <flutter_linux/flutter_linux.h>
#include <glib/gstdio.h>

#include "flutter/generated_plugin_registrant.h"

struct ClipboardSecretPayload {
  MyApplication* app;
  guint64 generation;
  gchar* secret;
  gsize secret_len;
};

struct _MyApplication {
  GtkApplication parent_instance;
  char** dart_entrypoint_arguments;
  GtkWindow* main_window;
  FlView* fl_view;
  FlMethodChannel* desktop_native_channel;
  GDBusConnection* session_bus;
  GCancellable* dbus_cancellable;
  GArray* active_notif_ids;
  guint notif_action_sub_id;
  guint notif_closed_sub_id;
  gulong focus_in_handler_id;
  gulong delete_event_handler_id;
  gulong destroy_handler_id;
  gboolean prevent_close;
  guint remap_timeout_id;
  guint nudge_idle_id;
  gint nudge_restore_w;
  gint nudge_restore_h;
  guint clipboard_clear_timeout_id;
  guint64 clipboard_generation;
  ClipboardSecretPayload* clipboard_active_payload;
};

struct RemapContext {
  MyApplication* app;
  gboolean urgent;
  FlMethodCall* pending_call;
};

G_DEFINE_TYPE(MyApplication, my_application, GTK_TYPE_APPLICATION)

static void cancel_window_timers(MyApplication* self) {
  if (self->remap_timeout_id != 0) {
    g_source_remove(self->remap_timeout_id);
    self->remap_timeout_id = 0;
  }
  if (self->nudge_idle_id != 0) {
    g_source_remove(self->nudge_idle_id);
    self->nudge_idle_id = 0;
  }
}

static gboolean on_nudge_restore_size(gpointer user_data) {
  MyApplication* self = MY_APPLICATION(user_data);
  self->nudge_idle_id = 0;
  if (self->main_window != nullptr &&
      self->nudge_restore_w > 0 && self->nudge_restore_h > 0) {
    gtk_window_resize(self->main_window, self->nudge_restore_w,
                      self->nudge_restore_h);
  }
  if (self->fl_view != nullptr) {
    gtk_widget_queue_draw(GTK_WIDGET(self->fl_view));
  }
  return G_SOURCE_REMOVE;
}

// Forces a compositor configure/resize round-trip after remapping a hidden
// GtkWindow on Wayland so Flutter 3.50's Impeller OpenGLESSDF swapchain does
// not stay stalled on a black frame.
static void schedule_impeller_redraw_nudge(MyApplication* self) {
  if (self->main_window == nullptr) {
    return;
  }
  if (self->fl_view != nullptr) {
    gtk_widget_grab_focus(GTK_WIDGET(self->fl_view));
    gtk_widget_queue_draw(GTK_WIDGET(self->fl_view));
  }
  GdkWindow* gdk_win = gtk_widget_get_window(GTK_WIDGET(self->main_window));
  gboolean maximized =
      gdk_win != nullptr &&
      (gdk_window_get_state(gdk_win) & GDK_WINDOW_STATE_MAXIMIZED) != 0;
  if (maximized) {
    if (self->fl_view != nullptr) {
      gtk_widget_queue_resize(GTK_WIDGET(self->fl_view));
      gtk_widget_queue_draw(GTK_WIDGET(self->fl_view));
    }
    return;
  }
  gint w = 0;
  gint h = 0;
  gtk_window_get_size(self->main_window, &w, &h);
  if (w > 0 && h > 0) {
    if (self->nudge_idle_id != 0) {
      g_source_remove(self->nudge_idle_id);
      self->nudge_idle_id = 0;
    }
    self->nudge_restore_w = w;
    self->nudge_restore_h = h;
    gtk_window_resize(self->main_window, w + 1, h);
    self->nudge_idle_id = g_idle_add(on_nudge_restore_size, self);
  }
}

static void respond_success_null(FlMethodCall* call) {
  if (call == nullptr) {
    return;
  }
  g_autoptr(FlMethodResponse) response =
      FL_METHOD_RESPONSE(fl_method_success_response_new(nullptr));
  fl_method_call_respond(call, response, nullptr);
}

static void finish_show_window(MyApplication* self,
                               gboolean urgent,
                               gboolean do_nudge) {
  if (self->main_window == nullptr) {
    return;
  }
  gtk_window_set_skip_taskbar_hint(self->main_window, FALSE);
  gtk_widget_show(GTK_WIDGET(self->main_window));
  gtk_window_deiconify(self->main_window);
  gtk_window_present(self->main_window);
  if (urgent) {
    gtk_window_set_urgency_hint(self->main_window, TRUE);
  }
  if (do_nudge) {
    schedule_impeller_redraw_nudge(self);
  } else if (self->fl_view != nullptr) {
    gtk_widget_grab_focus(GTK_WIDGET(self->fl_view));
    gtk_widget_queue_draw(GTK_WIDGET(self->fl_view));
  }
}

static gboolean remap_main_window_cb(gpointer user_data) {
  RemapContext* ctx = static_cast<RemapContext*>(user_data);
  MyApplication* self = ctx->app;
  if (self != nullptr) {
    self->remap_timeout_id = 0;
    finish_show_window(self, ctx->urgent, TRUE);
  }
  FlMethodCall* call = ctx->pending_call;
  ctx->pending_call = nullptr;
  if (call != nullptr) {
    respond_success_null(call);
    g_object_unref(call);
  }
  return G_SOURCE_REMOVE;
}

static void free_remap_context(gpointer user_data) {
  RemapContext* ctx = static_cast<RemapContext*>(user_data);
  if (ctx->pending_call != nullptr) {
    respond_success_null(ctx->pending_call);
    g_object_unref(ctx->pending_call);
    ctx->pending_call = nullptr;
  }
  g_free(ctx);
}

static void present_main_window(MyApplication* self,
                                gboolean urgent,
                                FlMethodCall* pending_call) {
  if (self->main_window == nullptr) {
    respond_success_null(pending_call);
    return;
  }
  cancel_window_timers(self);
  GtkWidget* widget = GTK_WIDGET(self->main_window);
  GdkWindow* gdk_win = gtk_widget_get_window(widget);
  gboolean visible = gtk_widget_get_visible(widget);
  gboolean minimized =
      gdk_win != nullptr &&
      (gdk_window_get_state(gdk_win) & GDK_WINDOW_STATE_ICONIFIED) != 0;
  gboolean active = gtk_window_is_active(self->main_window);
  const gchar* wayland_display = g_getenv("WAYLAND_DISPLAY");
  gboolean is_wayland =
      (wayland_display != nullptr && wayland_display[0] != '\0');

  if (!visible) {
    finish_show_window(self, urgent, TRUE);
    respond_success_null(pending_call);
  } else if (is_wayland && (minimized || !active)) {
    gtk_widget_hide(widget);
    RemapContext* ctx = g_new0(RemapContext, 1);
    ctx->app = self;
    ctx->urgent = urgent;
    ctx->pending_call = pending_call != nullptr
                            ? FL_METHOD_CALL(g_object_ref(pending_call))
                            : nullptr;
    self->remap_timeout_id = g_timeout_add_full(
        G_PRIORITY_DEFAULT, 60, remap_main_window_cb, ctx, free_remap_context);
  } else {
    finish_show_window(self, urgent, FALSE);
    respond_success_null(pending_call);
  }
}

static void on_window_destroy(GtkWidget* /*widget*/, gpointer user_data) {
  MyApplication* self = MY_APPLICATION(user_data);
  cancel_window_timers(self);
  self->focus_in_handler_id = 0;
  self->delete_event_handler_id = 0;
  self->destroy_handler_id = 0;
  self->fl_view = nullptr;
  self->main_window = nullptr;
}

static gboolean on_window_delete_event(GtkWidget* /*widget*/,
                                       GdkEvent* /*event*/,
                                       gpointer user_data) {
  MyApplication* self = MY_APPLICATION(user_data);
  if (self->prevent_close) {
    if (self->desktop_native_channel != nullptr) {
      fl_method_channel_invoke_method(self->desktop_native_channel,
                                      "onWindowClose", nullptr, nullptr,
                                      nullptr, nullptr);
    }
    return TRUE;
  }
  return FALSE;
}

static void close_active_notifications(MyApplication* self) {
  if (self->session_bus == nullptr || self->active_notif_ids == nullptr ||
      self->active_notif_ids->len == 0) {
    return;
  }
  for (guint i = 0; i < self->active_notif_ids->len; ++i) {
    guint32 notif_id = g_array_index(self->active_notif_ids, guint32, i);
    if (notif_id == 0) {
      continue;
    }
    g_dbus_connection_call(
        self->session_bus, "org.freedesktop.Notifications",
        "/org/freedesktop/Notifications", "org.freedesktop.Notifications",
        "CloseNotification", g_variant_new("(u)", notif_id), nullptr,
        G_DBUS_CALL_FLAGS_NONE, 1000, nullptr, nullptr, nullptr);
  }
  g_array_set_size(self->active_notif_ids, 0);
}

static gboolean remove_active_notif_id(MyApplication* self, guint32 notif_id) {
  if (self->active_notif_ids == nullptr || notif_id == 0) {
    return FALSE;
  }
  for (guint i = 0; i < self->active_notif_ids->len; ++i) {
    if (g_array_index(self->active_notif_ids, guint32, i) == notif_id) {
      g_array_remove_index_fast(self->active_notif_ids, i);
      return TRUE;
    }
  }
  return FALSE;
}

static void on_notify_reply(GObject* source_object,
                            GAsyncResult* res,
                            gpointer user_data) {
  g_autoptr(MyApplication) self = MY_APPLICATION(user_data);
  g_autoptr(GError) error = nullptr;
  g_autoptr(GVariant) reply = g_dbus_connection_call_finish(
      G_DBUS_CONNECTION(source_object), res, &error);
  if (error != nullptr || reply == nullptr ||
      !g_variant_is_of_type(reply, G_VARIANT_TYPE("(u)"))) {
    return;
  }
  guint32 notif_id = 0;
  g_variant_get(reply, "(u)", &notif_id);
  if (notif_id != 0 && self->active_notif_ids != nullptr) {
    g_array_append_val(self->active_notif_ids, notif_id);
  }
}

static gboolean on_window_focus_in(GtkWidget* widget,
                                   GdkEventFocus* /*event*/,
                                   gpointer user_data) {
  gtk_window_set_urgency_hint(GTK_WINDOW(widget), FALSE);
  close_active_notifications(MY_APPLICATION(user_data));
  return FALSE;
}

static void on_notification_action_invoked(GDBusConnection* /*connection*/,
                                           const gchar* /*sender_name*/,
                                           const gchar* /*object_path*/,
                                           const gchar* /*interface_name*/,
                                           const gchar* /*signal_name*/,
                                           GVariant* parameters,
                                           gpointer user_data) {
  MyApplication* self = MY_APPLICATION(user_data);
  if (self->main_window == nullptr || parameters == nullptr ||
      !g_variant_is_of_type(parameters, G_VARIANT_TYPE("(us)"))) {
    return;
  }
  guint32 notif_id = 0;
  const gchar* action_key = nullptr;
  g_variant_get(parameters, "(u&s)", &notif_id, &action_key);
  if (!remove_active_notif_id(self, notif_id)) {
    return;
  }
  if (action_key != nullptr && g_strcmp0(action_key, "default") == 0) {
    gtk_window_set_urgency_hint(self->main_window, FALSE);
    present_main_window(self, FALSE, nullptr);
  }
}

static void on_notification_closed(GDBusConnection* /*connection*/,
                                   const gchar* /*sender_name*/,
                                   const gchar* /*object_path*/,
                                   const gchar* /*interface_name*/,
                                   const gchar* /*signal_name*/,
                                   GVariant* parameters,
                                   gpointer user_data) {
  MyApplication* self = MY_APPLICATION(user_data);
  if (parameters == nullptr ||
      !g_variant_is_of_type(parameters, G_VARIANT_TYPE("(uu)"))) {
    return;
  }
  guint32 notif_id = 0;
  guint32 reason = 0;
  g_variant_get(parameters, "(uu)", &notif_id, &reason);
  (void)reason;
  remove_active_notif_id(self, notif_id);
}

static GDBusConnection* ensure_session_bus(MyApplication* self) {
  if (self->session_bus != nullptr) {
    return self->session_bus;
  }
  g_autoptr(GError) error = nullptr;
  self->session_bus = g_bus_get_sync(G_BUS_TYPE_SESSION, nullptr, &error);
  if (self->session_bus == nullptr) {
    return nullptr;
  }
  if (self->notif_action_sub_id == 0) {
    self->notif_action_sub_id = g_dbus_connection_signal_subscribe(
        self->session_bus, "org.freedesktop.Notifications",
        "org.freedesktop.Notifications", "ActionInvoked",
        "/org/freedesktop/Notifications", nullptr, G_DBUS_SIGNAL_FLAGS_NONE,
        on_notification_action_invoked, self, nullptr);
  }
  if (self->notif_closed_sub_id == 0) {
    self->notif_closed_sub_id = g_dbus_connection_signal_subscribe(
        self->session_bus, "org.freedesktop.Notifications",
        "org.freedesktop.Notifications", "NotificationClosed",
        "/org/freedesktop/Notifications", nullptr, G_DBUS_SIGNAL_FLAGS_NONE,
        on_notification_closed, self, nullptr);
  }
  return self->session_bus;
}

static void cancel_clipboard_timer(MyApplication* self) {
  if (self->clipboard_clear_timeout_id != 0) {
    g_source_remove(self->clipboard_clear_timeout_id);
    self->clipboard_clear_timeout_id = 0;
  }
}

static void scrub_and_free_clipboard_payload(ClipboardSecretPayload* payload) {
  if (payload == nullptr) {
    return;
  }
  if (payload->secret != nullptr) {
    volatile unsigned char* p =
        reinterpret_cast<volatile unsigned char*>(payload->secret);
    for (gsize i = 0; i < payload->secret_len; ++i) {
      p[i] = 0;
    }
    g_free(payload->secret);
    payload->secret = nullptr;
  }
  payload->secret_len = 0;
  g_free(payload);
}

static void on_clipboard_get_cb(GtkClipboard* /*clipboard*/,
                                GtkSelectionData* selection_data,
                                guint info,
                                gpointer user_data) {
  ClipboardSecretPayload* payload =
      static_cast<ClipboardSecretPayload*>(user_data);
  if (payload == nullptr) {
    return;
  }
  GdkAtom target = gtk_selection_data_get_target(selection_data);
  if (info == 1 ||
      target == gdk_atom_intern_static_string("x-kde-passwordManagerHint")) {
    static const guchar kSecretHint[] = "secret";
    gtk_selection_data_set(selection_data, target, 8, kSecretHint, 6);
    return;
  }
  if (payload->secret != nullptr) {
    gtk_selection_data_set_text(selection_data, payload->secret,
                                static_cast<gint>(payload->secret_len));
  }
}

static void on_clipboard_clear_cb(GtkClipboard* /*clipboard*/,
                                  gpointer user_data) {
  ClipboardSecretPayload* payload =
      static_cast<ClipboardSecretPayload*>(user_data);
  if (payload == nullptr) {
    return;
  }
  if (payload->app != nullptr &&
      payload->app->clipboard_active_payload == payload) {
    payload->app->clipboard_active_payload = nullptr;
    cancel_clipboard_timer(payload->app);
  }
  scrub_and_free_clipboard_payload(payload);
}

static gboolean on_clipboard_clear_timeout_cb(gpointer user_data) {
  MyApplication* self = MY_APPLICATION(user_data);
  self->clipboard_clear_timeout_id = 0;
  if (self->clipboard_active_payload != nullptr &&
      self->clipboard_active_payload->generation ==
          self->clipboard_generation) {
    GtkClipboard* clipboard = gtk_clipboard_get(GDK_SELECTION_CLIPBOARD);
    if (clipboard != nullptr) {
      gtk_clipboard_clear(clipboard);
    }
  }
  return G_SOURCE_REMOVE;
}

static void handle_copy_sensitive_clipboard(MyApplication* self,
                                            FlValue* args,
                                            FlMethodCall* method_call) {
  if (args == nullptr || fl_value_get_type(args) != FL_VALUE_TYPE_MAP) {
    g_autoptr(FlMethodResponse) response = FL_METHOD_RESPONSE(
        fl_method_error_response_new("INVALID_ARGS",
                                     "copySensitiveClipboard expects a map",
                                     nullptr));
    fl_method_call_respond(method_call, response, nullptr);
    return;
  }
  FlValue* text_val = fl_value_lookup_string(args, "text");
  if (text_val == nullptr ||
      fl_value_get_type(text_val) != FL_VALUE_TYPE_STRING) {
    g_autoptr(FlMethodResponse) response = FL_METHOD_RESPONSE(
        fl_method_error_response_new("INVALID_ARGS",
                                     "copySensitiveClipboard requires text",
                                     nullptr));
    fl_method_call_respond(method_call, response, nullptr);
    return;
  }
  const gchar* text = fl_value_get_string(text_val);
  gint64 ttl_seconds = 30;
  FlValue* ttl_val = fl_value_lookup_string(args, "ttlSeconds");
  if (ttl_val != nullptr && fl_value_get_type(ttl_val) == FL_VALUE_TYPE_INT) {
    ttl_seconds = fl_value_get_int(ttl_val);
  }
  if (ttl_seconds < 0) {
    ttl_seconds = 0;
  } else if (ttl_seconds > 86400) {
    ttl_seconds = 86400;
  }

  GtkClipboard* clipboard = gtk_clipboard_get(GDK_SELECTION_CLIPBOARD);
  if (clipboard == nullptr) {
    g_autoptr(FlMethodResponse) response = FL_METHOD_RESPONSE(
        fl_method_error_response_new("CLIPBOARD_FAILED",
                                     "GDK_SELECTION_CLIPBOARD unavailable",
                                     nullptr));
    fl_method_call_respond(method_call, response, nullptr);
    return;
  }

  static const GtkTargetEntry kClipboardTargets[] = {
      {const_cast<gchar*>("UTF8_STRING"), 0, 0},
      {const_cast<gchar*>("text/plain;charset=utf-8"), 0, 0},
      {const_cast<gchar*>("text/plain"), 0, 0},
      {const_cast<gchar*>("STRING"), 0, 0},
      {const_cast<gchar*>("x-kde-passwordManagerHint"), 0, 1},
  };

  cancel_clipboard_timer(self);
  const guint64 next_generation = ++self->clipboard_generation;
  ClipboardSecretPayload* payload = g_new0(ClipboardSecretPayload, 1);
  payload->app = self;
  payload->generation = next_generation;
  payload->secret = g_strdup(text);
  payload->secret_len = std::strlen(text);

  gboolean ok = gtk_clipboard_set_with_data(
      clipboard, kClipboardTargets,
      static_cast<gint>(G_N_ELEMENTS(kClipboardTargets)), on_clipboard_get_cb,
      on_clipboard_clear_cb, payload);
  if (!ok) {
    scrub_and_free_clipboard_payload(payload);
    g_autoptr(FlMethodResponse) response = FL_METHOD_RESPONSE(
        fl_method_error_response_new("CLIPBOARD_FAILED",
                                     "gtk_clipboard_set_with_data failed",
                                     nullptr));
    fl_method_call_respond(method_call, response, nullptr);
    return;
  }

  self->clipboard_active_payload = payload;
  gtk_clipboard_set_can_store(clipboard, nullptr, 0);
  if (ttl_seconds > 0) {
    self->clipboard_clear_timeout_id = g_timeout_add_seconds(
        static_cast<guint>(ttl_seconds), on_clipboard_clear_timeout_cb, self);
  }
  respond_success_null(method_call);
}

static void handle_show_notification(MyApplication* self, FlValue* args) {
  if (args == nullptr || fl_value_get_type(args) != FL_VALUE_TYPE_MAP) {
    return;
  }
  FlValue* title_val = fl_value_lookup_string(args, "title");
  FlValue* body_val = fl_value_lookup_string(args, "body");
  FlValue* urgent_val = fl_value_lookup_string(args, "urgent");

  const gchar* title =
      (title_val != nullptr && fl_value_get_type(title_val) == FL_VALUE_TYPE_STRING)
          ? fl_value_get_string(title_val)
          : "FreshWarden";
  const gchar* body =
      (body_val != nullptr && fl_value_get_type(body_val) == FL_VALUE_TYPE_STRING)
          ? fl_value_get_string(body_val)
          : "";
  gboolean urgent =
      (urgent_val != nullptr && fl_value_get_type(urgent_val) == FL_VALUE_TYPE_BOOL)
          ? fl_value_get_bool(urgent_val)
          : FALSE;

  GDBusConnection* bus = ensure_session_bus(self);
  if (bus == nullptr) {
    return;
  }

  GVariantBuilder actions_builder;
  g_variant_builder_init(&actions_builder, G_VARIANT_TYPE_STRING_ARRAY);
  g_variant_builder_add(&actions_builder, "s", "default");
  g_variant_builder_add(&actions_builder, "s", "Open");

  GVariantBuilder hints_builder;
  g_variant_builder_init(&hints_builder, G_VARIANT_TYPE("a{sv}"));
  g_variant_builder_add(&hints_builder, "{sv}", "desktop-entry",
                        g_variant_new_string(APPLICATION_ID));
  // Use NORMAL urgency (1) + transient hint so Linux notification daemons honor
  // expire_timeout and auto-dismiss instead of keeping CRITICAL popups sticky.
  g_variant_builder_add(&hints_builder, "{sv}", "urgency",
                        g_variant_new_byte(1));
  g_variant_builder_add(&hints_builder, "{sv}", "transient",
                        g_variant_new_boolean(TRUE));

  g_dbus_connection_call(
      bus, "org.freedesktop.Notifications", "/org/freedesktop/Notifications",
      "org.freedesktop.Notifications", "Notify",
      g_variant_new("(susssasa{sv}i)", "FreshWarden", static_cast<guint32>(0),
                    APPLICATION_ID, title, body, &actions_builder,
                    &hints_builder, static_cast<gint32>(urgent ? 8000 : 5000)),
      nullptr, G_DBUS_CALL_FLAGS_NONE, 3000, self->dbus_cancellable,
      on_notify_reply, g_object_ref(self));
}

static void desktop_native_method_call_cb(FlMethodChannel* /*channel*/,
                                          FlMethodCall* method_call,
                                          gpointer user_data) {
  MyApplication* self = MY_APPLICATION(user_data);
  const gchar* method = fl_method_call_get_name(method_call);
  FlValue* args = fl_method_call_get_args(method_call);

  if (g_strcmp0(method, "setPreventClose") == 0) {
    gboolean prevent = FALSE;
    if (args != nullptr && fl_value_get_type(args) == FL_VALUE_TYPE_MAP) {
      FlValue* val = fl_value_lookup_string(args, "preventClose");
      if (val != nullptr && fl_value_get_type(val) == FL_VALUE_TYPE_BOOL) {
        prevent = fl_value_get_bool(val);
      }
    }
    self->prevent_close = prevent;
    respond_success_null(method_call);
    return;
  }

  if (g_strcmp0(method, "showWindow") == 0) {
    gboolean urgent = FALSE;
    if (args != nullptr && fl_value_get_type(args) == FL_VALUE_TYPE_MAP) {
      FlValue* val = fl_value_lookup_string(args, "urgent");
      if (val != nullptr && fl_value_get_type(val) == FL_VALUE_TYPE_BOOL) {
        urgent = fl_value_get_bool(val);
      }
    }
    present_main_window(self, urgent, method_call);
    return;
  }

  if (g_strcmp0(method, "hideWindow") == 0) {
    cancel_window_timers(self);
    if (self->main_window != nullptr) {
      gtk_widget_hide(GTK_WIDGET(self->main_window));
    }
    respond_success_null(method_call);
    return;
  }

  if (g_strcmp0(method, "focusWindow") == 0) {
    if (self->main_window != nullptr &&
        gtk_widget_get_visible(GTK_WIDGET(self->main_window))) {
      gtk_window_deiconify(self->main_window);
      gtk_window_present(self->main_window);
      if (self->fl_view != nullptr) {
        gtk_widget_grab_focus(GTK_WIDGET(self->fl_view));
      }
    }
    respond_success_null(method_call);
    return;
  }

  if (g_strcmp0(method, "isVisible") == 0) {
    gboolean visible =
        self->main_window != nullptr &&
        gtk_widget_get_visible(GTK_WIDGET(self->main_window));
    g_autoptr(FlValue) result = fl_value_new_bool(visible);
    g_autoptr(FlMethodResponse) response =
        FL_METHOD_RESPONSE(fl_method_success_response_new(result));
    fl_method_call_respond(method_call, response, nullptr);
    return;
  }

  if (g_strcmp0(method, "requestAttention") == 0) {
    if (self->main_window != nullptr) {
      gtk_window_set_urgency_hint(self->main_window, TRUE);
    }
    respond_success_null(method_call);
    return;
  }

  if (g_strcmp0(method, "showNotification") == 0) {
    handle_show_notification(self, args);
    respond_success_null(method_call);
    return;
  }

  if (g_strcmp0(method, "copySensitiveClipboard") == 0) {
    handle_copy_sensitive_clipboard(self, args, method_call);
    return;
  }

  if (g_strcmp0(method, "dismissNotifications") == 0) {
    close_active_notifications(self);
    respond_success_null(method_call);
    return;
  }

  g_autoptr(FlMethodResponse) response =
      FL_METHOD_RESPONSE(fl_method_not_implemented_response_new());
  fl_method_call_respond(method_call, response, nullptr);
}

// Called when first Flutter frame received.
static void first_frame_cb(MyApplication* self, FlView* view) {
  gtk_widget_show(gtk_widget_get_toplevel(GTK_WIDGET(view)));
}

static gboolean has_system_data_file(const gchar* subdir,
                                     const gchar* filename) {
  const gchar* const* dirs = g_get_system_data_dirs();
  if (dirs == nullptr) {
    return FALSE;
  }
  for (gsize i = 0; dirs[i] != nullptr; ++i) {
    g_autofree gchar* candidate =
        g_build_filename(dirs[i], subdir, filename, nullptr);
    if (g_file_test(candidate, G_FILE_TEST_IS_REGULAR)) {
      return TRUE;
    }
  }
  return FALSE;
}

static void cleanup_stale_nix_desktop_entry(const gchar* data_dir) {
  g_autofree gchar* desktop_path = g_build_filename(
      data_dir, "applications", APPLICATION_ID ".desktop", nullptr);
  if (!g_file_test(desktop_path, G_FILE_TEST_IS_REGULAR)) {
    return;
  }
  g_autofree gchar* contents = nullptr;
  if (g_file_get_contents(desktop_path, &contents, nullptr, nullptr) &&
      contents != nullptr &&
      (std::strstr(contents, "Exec=/nix/store/") != nullptr ||
       std::strstr(contents, "Exec=\"/nix/store/") != nullptr)) {
    g_unlink(desktop_path);
  }
}

// Quotes and escapes an executable path for a FreeDesktop Desktop Entry Exec=
// argument (handles spaces, quotes, backslashes, $, backticks, and % codes).
static gchar* escape_desktop_exec_arg(const gchar* arg) {
  GString* out = g_string_new("\"");
  for (const gchar* p = arg; *p != '\0'; ++p) {
    switch (*p) {
      case '\\':
        g_string_append(out, "\\\\\\\\");
        break;
      case '"':
      case '`':
      case '$':
        g_string_append(out, "\\\\");
        g_string_append_c(out, *p);
        break;
      case '%':
        g_string_append(out, "%%");
        break;
      case '\n':
      case '\r':
        break;
      default:
        g_string_append_c(out, *p);
        break;
    }
  }
  g_string_append_c(out, '"');
  return g_string_free(out, FALSE);
}

// Ensures Wayland compositors (e.g. KDE KWin) can resolve the app icon and
// human-readable name via app_id -> .desktop lookup even when run from build/.
static void ensure_wayland_desktop_entry(const gchar* exe_path,
                                         const gchar* icon_path) {
  const gchar* data_dir = g_get_user_data_dir();
  if (data_dir == nullptr || exe_path == nullptr || icon_path == nullptr) {
    return;
  }

  if (!has_system_data_file("icons/hicolor/256x256/apps",
                            APPLICATION_ID ".png")) {
    g_autofree gchar* icon_dir = g_build_filename(
        data_dir, "icons", "hicolor", "256x256", "apps", nullptr);
    if (g_mkdir_with_parents(icon_dir, 0755) == 0 &&
        g_file_test(icon_path, G_FILE_TEST_IS_REGULAR)) {
      g_autofree gchar* dest_icon =
          g_build_filename(icon_dir, APPLICATION_ID ".png", nullptr);
      g_autofree gchar* icon_bytes = nullptr;
      gsize icon_len = 0;
      if (g_file_get_contents(icon_path, &icon_bytes, &icon_len, nullptr)) {
        g_file_set_contents(dest_icon, icon_bytes,
                            static_cast<gssize>(icon_len), nullptr);
      }
    }
  }

  gboolean is_nix_store = g_str_has_prefix(exe_path, "/nix/store/");
  if (has_system_data_file("applications", APPLICATION_ID ".desktop") ||
      is_nix_store) {
    cleanup_stale_nix_desktop_entry(data_dir);
    return;
  }

  g_autofree gchar* apps_dir = g_build_filename(data_dir, "applications", nullptr);
  if (g_mkdir_with_parents(apps_dir, 0755) != 0) {
    return;
  }

  g_autofree gchar* desktop_path =
      g_build_filename(apps_dir, APPLICATION_ID ".desktop", nullptr);
  g_autofree gchar* escaped_exe = escape_desktop_exec_arg(exe_path);
  g_autofree gchar* desktop_content = g_strdup_printf(
      "[Desktop Entry]\n"
      "Version=1.0\n"
      "Type=Application\n"
      "Name=FreshWarden\n"
      "GenericName=Password Manager\n"
      "Comment=Cross-platform Bitwarden-compatible password manager\n"
      "Exec=%s %%U\n"
      "Icon=%s\n"
      "Terminal=false\n"
      "Categories=Utility;Security;\n"
      "StartupWMClass=%s\n"
      "StartupNotify=true\n",
      escaped_exe, APPLICATION_ID, APPLICATION_ID);
  g_file_set_contents(desktop_path, desktop_content, -1, nullptr);
}

// Implements GApplication::activate.
static void my_application_activate(GApplication* application) {
  MyApplication* self = MY_APPLICATION(application);
  if (self->main_window != nullptr) {
    present_main_window(self, FALSE, nullptr);
    return;
  }

  GtkWindow* window =
      GTK_WINDOW(gtk_application_window_new(GTK_APPLICATION(application)));
  gtk_window_set_default_size(window, 1280, 720);

  // If you want to use a header bar, uncomment the following lines.
  // Header bars are commonly used in GNOME based desktop environments and
  // allow additional widgets to be added to the title bar.
  // See https://docs.gtk.org/gtk3/class.HeaderBar.html
  // GtkHeaderBar* header_bar = GTK_HEADER_BAR(gtk_header_bar_new());
  // gtk_widget_show(GTK_WIDGET(header_bar));
  // gtk_header_bar_set_show_close_button(header_bar, TRUE);
  // gtk_window_set_titlebar(window, GTK_WIDGET(header_bar));

  gtk_window_set_title(window, "FreshWarden");
  self->main_window = window;
  self->focus_in_handler_id = g_signal_connect(
      G_OBJECT(window), "focus-in-event", G_CALLBACK(on_window_focus_in), self);
  self->delete_event_handler_id = g_signal_connect(
      G_OBJECT(window), "delete-event", G_CALLBACK(on_window_delete_event),
      self);
  self->destroy_handler_id = g_signal_connect(
      G_OBJECT(window), "destroy", G_CALLBACK(on_window_destroy), self);

  // Load bundled application icon relative to the executable path (best-effort).
  g_autofree gchar* exe_path = g_file_read_link("/proc/self/exe", nullptr);
  if (exe_path != nullptr) {
    g_autofree gchar* exe_dir = g_path_get_dirname(exe_path);
    g_autofree gchar* icon_path = g_build_filename(
        exe_dir, "data", "flutter_assets", "assets", "icons",
        "app_icon_256.png", nullptr);
    if (g_file_test(icon_path, G_FILE_TEST_IS_REGULAR)) {
      gtk_window_set_icon_from_file(window, icon_path, nullptr);
      ensure_wayland_desktop_entry(exe_path, icon_path);
    }
  }

  g_autoptr(FlDartProject) project = fl_dart_project_new();
  fl_dart_project_set_dart_entrypoint_arguments(
      project, self->dart_entrypoint_arguments);

  FlView* view = fl_view_new(project);
  self->fl_view = view;
  GdkRGBA background_color;
  // Background defaults to black, override it here if necessary, e.g. #00000000
  // for transparent.
  gdk_rgba_parse(&background_color, "#000000");
  fl_view_set_background_color(view, &background_color);
  gtk_widget_show(GTK_WIDGET(view));
  gtk_container_add(GTK_CONTAINER(window), GTK_WIDGET(view));

  // Show the window when Flutter renders.
  // Requires the view to be realized so we can start rendering.
  g_signal_connect_swapped(view, "first-frame", G_CALLBACK(first_frame_cb),
                           self);
  gtk_widget_realize(GTK_WIDGET(view));

  fl_register_plugins(FL_PLUGIN_REGISTRY(view));

  g_autoptr(FlStandardMethodCodec) codec = fl_standard_method_codec_new();
  g_clear_object(&self->desktop_native_channel);
  self->desktop_native_channel = fl_method_channel_new(
      fl_engine_get_binary_messenger(fl_view_get_engine(view)),
      "com.freshwarden/desktop_native", FL_METHOD_CODEC(codec));
  fl_method_channel_set_method_call_handler(self->desktop_native_channel,
                                            desktop_native_method_call_cb, self,
                                            nullptr);

  gtk_widget_grab_focus(GTK_WIDGET(view));
}

// Implements GApplication::local_command_line.
static gboolean my_application_local_command_line(GApplication* application,
                                                  gchar*** arguments,
                                                  int* exit_status) {
  MyApplication* self = MY_APPLICATION(application);
  // Strip out the first argument as it is the binary name.
  self->dart_entrypoint_arguments = g_strdupv(*arguments + 1);

  g_autoptr(GError) error = nullptr;
  if (!g_application_register(application, nullptr, &error)) {
    g_warning("Failed to register: %s", error->message);
    *exit_status = 1;
    return TRUE;
  }

  g_application_activate(application);
  *exit_status = 0;

  return TRUE;
}

// Implements GApplication::startup.
static void my_application_startup(GApplication* application) {
  // MyApplication* self = MY_APPLICATION(object);

  // Perform any actions required at application startup.

  G_APPLICATION_CLASS(my_application_parent_class)->startup(application);
}

// Implements GApplication::shutdown.
static void my_application_shutdown(GApplication* application) {
  // MyApplication* self = MY_APPLICATION(object);

  // Perform any actions required at application shutdown.

  G_APPLICATION_CLASS(my_application_parent_class)->shutdown(application);
}

// Implements GObject::dispose.
static void my_application_dispose(GObject* object) {
  MyApplication* self = MY_APPLICATION(object);
  cancel_window_timers(self);
  cancel_clipboard_timer(self);
  if (self->clipboard_active_payload != nullptr) {
    self->clipboard_active_payload->app = nullptr;
    self->clipboard_active_payload = nullptr;
    GtkClipboard* clipboard = gtk_clipboard_get(GDK_SELECTION_CLIPBOARD);
    if (clipboard != nullptr) {
      gtk_clipboard_clear(clipboard);
    }
  }
  if (self->dbus_cancellable != nullptr) {
    g_cancellable_cancel(self->dbus_cancellable);
  }
  close_active_notifications(self);
  g_clear_object(&self->dbus_cancellable);
  g_clear_pointer(&self->active_notif_ids, g_array_unref);
  if (self->session_bus != nullptr && self->notif_action_sub_id != 0) {
    g_dbus_connection_signal_unsubscribe(self->session_bus,
                                         self->notif_action_sub_id);
    self->notif_action_sub_id = 0;
  }
  if (self->session_bus != nullptr && self->notif_closed_sub_id != 0) {
    g_dbus_connection_signal_unsubscribe(self->session_bus,
                                         self->notif_closed_sub_id);
    self->notif_closed_sub_id = 0;
  }
  if (self->main_window != nullptr && self->focus_in_handler_id != 0) {
    g_signal_handler_disconnect(self->main_window, self->focus_in_handler_id);
    self->focus_in_handler_id = 0;
  }
  if (self->main_window != nullptr && self->delete_event_handler_id != 0) {
    g_signal_handler_disconnect(self->main_window,
                                self->delete_event_handler_id);
    self->delete_event_handler_id = 0;
  }
  if (self->main_window != nullptr && self->destroy_handler_id != 0) {
    g_signal_handler_disconnect(self->main_window, self->destroy_handler_id);
    self->destroy_handler_id = 0;
  }
  self->fl_view = nullptr;
  self->main_window = nullptr;
  g_clear_object(&self->desktop_native_channel);
  g_clear_object(&self->session_bus);
  g_clear_pointer(&self->dart_entrypoint_arguments, g_strfreev);
  G_OBJECT_CLASS(my_application_parent_class)->dispose(object);
}

static void my_application_class_init(MyApplicationClass* klass) {
  G_APPLICATION_CLASS(klass)->activate = my_application_activate;
  G_APPLICATION_CLASS(klass)->local_command_line =
      my_application_local_command_line;
  G_APPLICATION_CLASS(klass)->startup = my_application_startup;
  G_APPLICATION_CLASS(klass)->shutdown = my_application_shutdown;
  G_OBJECT_CLASS(klass)->dispose = my_application_dispose;
}

static void my_application_init(MyApplication* self) {
  self->dbus_cancellable = g_cancellable_new();
  self->active_notif_ids = g_array_new(FALSE, FALSE, sizeof(guint32));
}

MyApplication* my_application_new() {
  // Set the program name to the application ID, which helps various systems
  // like GTK and desktop environments map this running application to its
  // corresponding .desktop file. This ensures better integration by allowing
  // the application to be recognized beyond its binary name.
  g_set_prgname(APPLICATION_ID);
  g_set_application_name("FreshWarden");

#if GLIB_CHECK_VERSION(2, 74, 0)
  const GApplicationFlags app_flags = G_APPLICATION_DEFAULT_FLAGS;
#else
  const GApplicationFlags app_flags = G_APPLICATION_FLAGS_NONE;
#endif
  return MY_APPLICATION(g_object_new(my_application_get_type(),
                                     "application-id", APPLICATION_ID, "flags",
                                     app_flags, nullptr));
}
