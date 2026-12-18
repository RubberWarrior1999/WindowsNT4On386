"""Same independent PIT ROM calibration for the separate exception observer."""
import inspect
import calibrate_selector_clock_v40 as c

if __name__=='__main__':
    scope=dict(c.__dict__,LAB=c.OUT/'clock-calibration-exceptions')
    code=inspect.getsource(c.main);assert "exe=OUT/'observer/86Box.exe'" in code
    code=code.replace("exe=OUT/'observer/86Box.exe'","exe=OUT/'observer-exceptions/86Box.exe'")
    exec(compile(code,'<exception observer independent clock calibration>','exec'),scope);scope['main']()
