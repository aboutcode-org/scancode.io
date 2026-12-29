from django.db import migrations

REDACTED_DELIVERY_ERROR = "Delivery failed: the error details were removed."


def redact_delivery_errors(apps, schema_editor):
    """Replace the stored delivery errors, which can include the webhook secret URL."""
    WebhookDelivery = apps.get_model("scanpipe", "WebhookDelivery")
    WebhookDelivery.objects.exclude(delivery_error="").update(
        delivery_error=REDACTED_DELIVERY_ERROR
    )


class Migration(migrations.Migration):
    dependencies = [
        ("scanpipe", "0088_alter_discoveredpackagescore_scoring_tool_and_more"),
    ]

    operations = [
        migrations.RunPython(
            redact_delivery_errors,
            reverse_code=migrations.RunPython.noop,
        ),
    ]
