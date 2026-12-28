/* SPDX-License-Identifier: GPL-3.0-only */
#include "gaudit-shield-color.h"

#include <adwaita.h>
#include <math.h>

#if ADW_CHECK_VERSION(1, 6, 0)

/* How far in hue the shields' color must be from success, warning and
 * error, so a shield never reads as one of them. */
#define MIN_HUE_DISTANCE 45.0

static GtkCssProvider *provider;
static GtkWidget *probe;  /* a window never shown, to read the theme's colors */
static guint idle_id;

static double clamp01(double v)
{
    return v < 0.0 ? 0.0 : v > 1.0 ? 1.0 : v;
}

static double hue(const GdkRGBA *c)
{
    double r = clamp01(c->red), g = clamp01(c->green), b = clamp01(c->blue);
    double max = fmax(r, fmax(g, b)), min = fmin(r, fmin(g, b)), d = max - min;
    if (d <= 0.0)
        return 0.0;
    double h = max == r ? fmod((g - b) / d, 6.0) : max == g ? (b - r) / d + 2.0 : (r - g) / d + 4.0;
    h *= 60.0;
    return h < 0.0 ? h + 360.0 : h;
}

/* A color with so little of any hue that it reads as gray (GNOME's slate):
 * it says nothing a shield could be told apart by. */
static gboolean grayish(const GdkRGBA *c)
{
    double r = clamp01(c->red), g = clamp01(c->green), b = clamp01(c->blue);
    return fmax(r, fmax(g, b)) - fmin(r, fmin(g, b)) < 0.2;
}

static double hue_distance(double a, double b)
{
    double d = fabs(a - b);
    return d > 180.0 ? 360.0 - d : d;
}

/* The color the theme gives a widget with that style class. */
static GdkRGBA theme_color(const char *css_class)
{
    if (probe == NULL) {
        probe = gtk_window_new();
        g_object_ref_sink(probe);
        gtk_window_set_child(GTK_WINDOW(probe), gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 0));
    }
    GtkWidget *box = gtk_window_get_child(GTK_WINDOW(probe));
    GtkWidget *label = gtk_label_new(NULL);
    gtk_widget_add_css_class(label, css_class);
    gtk_box_append(GTK_BOX(box), label);
    GdkRGBA color;
    gtk_widget_get_color(label, &color);
    gtk_box_remove(GTK_BOX(box), label);
    return color;
}

static const char *hex(const GdkRGBA *c)
{
    static char buf[4][8];
    static int next;
    char *b = buf[next++ % 4];
    g_snprintf(b, sizeof buf[0], "#%02x%02x%02x", (int)lround(clamp01(c->red) * 255),
               (int)lround(clamp01(c->green) * 255), (int)lround(clamp01(c->blue) * 255));
    return b;
}

static double nearest_distance(double h, const double *taken, gsize n)
{
    double best = 360.0;
    for (gsize i = 0; i < n; i++)
        best = fmin(best, hue_distance(h, taken[i]));
    return best;
}

static void choose(void)
{
    AdwStyleManager *sm = adw_style_manager_get_default();
    const char *roles[] = { "success", "warning", "error" };
    GdkRGBA colors[G_N_ELEMENTS(roles)];
    double taken[G_N_ELEMENTS(roles)];
    for (gsize i = 0; i < G_N_ELEMENTS(roles); i++) {
        colors[i] = theme_color(roles[i]);
        taken[i] = hue(&colors[i]);
    }
    GdkRGBA *active = adw_style_manager_get_accent_color_rgba(sm);
    GdkRGBA chosen = *active;
    double active_hue = hue(active);
    if (grayish(active) || nearest_distance(active_hue, taken, G_N_ELEMENTS(taken)) < MIN_HUE_DISTANCE) {
        /* Gray, or too close: the nearest of GNOME's accent colors that is
         * far enough, never the gray one. If none is, the user's own
         * stays. */
        double best = 361.0;
        for (int a = ADW_ACCENT_COLOR_BLUE; a <= ADW_ACCENT_COLOR_SLATE; a++) {
            GdkRGBA c;
            adw_accent_color_to_rgba((AdwAccentColor)a, &c);
            double h = hue(&c);
            if (grayish(&c) || nearest_distance(h, taken, G_N_ELEMENTS(taken)) < MIN_HUE_DISTANCE)
                continue;
            double d = hue_distance(h, active_hue);
            if (d < best) {
                best = d;
                chosen = c;
            }
        }
    }
    gdk_rgba_free(active);
    /* The palette is replaced as a whole, so the theme's own three are
     * given with it, or the other shields would lose their color. */
    GString *css = g_string_new("statuspage { -gtk-icon-palette: ");
    for (gsize i = 0; i < G_N_ELEMENTS(roles); i++)
        g_string_append_printf(css, "%s %s, ", roles[i], hex(&colors[i]));
    g_string_append_printf(css, "accent %s; }", hex(&chosen));
    gtk_css_provider_load_from_string(provider, css->str);
    g_string_free(css, TRUE);
}

static gboolean on_idle(gpointer data)
{
    (void)data;
    idle_id = 0;
    choose();
    return G_SOURCE_REMOVE;
}

/* After the theme has taken the change in, so its colors are the new ones. */
static void on_changed(GObject *object, GParamSpec *pspec, gpointer data)
{
    (void)object;
    (void)pspec;
    (void)data;
    if (idle_id == 0)
        idle_id = g_idle_add(on_idle, NULL);
}

void gaudit_shield_color_init(void)
{
    if (provider != NULL)
        return;
    provider = gtk_css_provider_new();
    gtk_style_context_add_provider_for_display(gdk_display_get_default(), GTK_STYLE_PROVIDER(provider),
                                               GTK_STYLE_PROVIDER_PRIORITY_APPLICATION + 1);
    AdwStyleManager *sm = adw_style_manager_get_default();
    g_signal_connect(sm, "notify::accent-color-rgba", G_CALLBACK(on_changed), NULL);
    g_signal_connect(sm, "notify::dark", G_CALLBACK(on_changed), NULL);
    g_signal_connect(sm, "notify::high-contrast", G_CALLBACK(on_changed), NULL);
    choose();
}

#else

/* Without libadwaita's accent colors the theme's accent stays. */
void gaudit_shield_color_init(void)
{
}

#endif
