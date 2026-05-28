from core.common.signals import band, clamp01


def test_clamp01_limita_entre_cero_y_uno():
    # Las señales internas deben quedar normalizadas al rango 0.0 a 1.0.
    assert clamp01(-0.5) == 0.0
    assert clamp01(0.45) == 0.45
    assert clamp01(1.5) == 1.0


def test_band_devuelve_bandas_abstractas():
    # Las bandas evitan guardar detalle innecesario y sirven para memoria inmunológica.
    assert band(0.1) == "low"
    assert band(0.5) == "medium"
    assert band(0.9) == "high"
