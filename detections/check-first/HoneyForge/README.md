# HoneyForge: check these first

These rules converted, but each has something to check in your tenant before you switch it on.

## HoneyForge - Deception Sensor Interaction

`honeyforge-deception-sensor-interaction.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/HoneyForge/Analytic%20Rules/HoneyForge_DeceptionSensorInteraction.yaml)

- If creating it fails with a vague 400 error, the cause is usually tostring() on a dynamic column. Choose Every hour below and try again.
