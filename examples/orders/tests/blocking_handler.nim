## Of its own because `req.blocking:` in a module that imports an async adapter is
## the awaitable form.
import vortex

proc worker*(req: Request, res: Response) =
  req.blocking: raise newException(ValueError, "cause-blocking")
